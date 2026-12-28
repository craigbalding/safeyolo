"""Host-only WebRTC audio for the paired Coord browser. No Coord API access."""

import argparse
import asyncio
import collections
import contextlib
import io
import ipaddress
import json
import logging
import os
import re
import signal
import stat
import subprocess
import tempfile
import textwrap
import time
import urllib.request
import uuid
import wave
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path

import aioice.ice
import av
import numpy as np
from aiortc import AudioStreamTrack, RTCBundlePolicy, RTCConfiguration, RTCPeerConnection
from aiortc import RTCSessionDescription
from aiortc.mediastreams import MediaStreamError
from faster_whisper import WhisperModel
try:
    from piper_tts import PiperVoice
except ImportError:
    from piper.voice import PiperVoice

LOG = logging.getLogger("coord-voice")
TAILNETS = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))
MAX_REQUEST = 24 * 1024
LEASE = 300
RECORD_RATE = 16000
PLAY_RATE = 48000
FRAME = 960

# Continuous hands-free endpointing parameters (16 kHz mono PCM) with adaptive
# ambient noise floor and 1.0 s byte-counted pre-roll so soft opening words are
# preserved while Silero + Whisper confidence gates block room-noise phantoms.
VAD_MIN_SPEECH_RMS = 0.014
VAD_MIN_SILENCE_RMS = 0.008
VAD_SPEECH_RATIO = 2.6
VAD_SILENCE_RATIO = 1.5
VAD_NOISE_FLOOR_INIT = 0.005
VAD_NOISE_FLOOR_MIN = 0.002
VAD_NOISE_FLOOR_MAX = 0.025
VAD_ONSET_SECONDS = 0.12
VAD_SILENCE_SECONDS = 1.25
VAD_MIN_SPEECH_SECONDS = 0.35
VAD_MAX_UTTERANCE_SECONDS = 30.0
VAD_PREROLL_SECONDS = 1.0
VAD_PREROLL_BYTES = int(RECORD_RATE * 2 * VAD_PREROLL_SECONDS)
VAD_POST_TTS_GUARD_SECONDS = 0.45
MAX_NO_SPEECH_PROB = 0.45
MIN_AVG_LOGPROB = -0.75
DEFAULT_WHISPER_MODEL = "Systran/faster-distil-whisper-medium.en"
DEFAULT_WHISPER_BEAM_SIZE = 3
DEFAULT_PARAKEET_MODEL = "nemo-parakeet-tdt-0.6b-v2"
DEFAULT_PARAKEET_QUANTIZATION = "int8"
NORMALIZE_TARGET_PEAK = 0.70
NORMALIZE_MAX_GAIN = 8.0
NORMALIZE_MIN_PEAK = 0.008
NORMALIZE_MIN_RMS = 0.002


def normalize_audio(samples):
    """Gently normalize quiet speech without boosting pure room silence."""
    if not samples.size:
        return samples
    peak = float(np.max(np.abs(samples)))
    if peak < NORMALIZE_MIN_PEAK:
        return samples
    rms = float(np.sqrt(np.mean(samples * samples)))
    if rms < NORMALIZE_MIN_RMS:
        return samples
    gain = min(NORMALIZE_MAX_GAIN, NORMALIZE_TARGET_PEAK / peak)
    if gain <= 1.05:
        return samples
    return np.clip(samples * gain, -1.0, 1.0).astype(np.float32)


def encode_wav_bytes(samples):
    """Encode float32 [-1, 1] mono samples at RECORD_RATE as 16-bit PCM WAV bytes."""
    pcm = np.clip(samples * 32767.0, -32768.0, 32767.0).astype(np.int16)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(RECORD_RATE)
        wav.writeframes(pcm.tobytes())
    return buf.getvalue()


def build_multipart_audio(wav_bytes, *, model, language="en", prompt=None):
    """Build a standard OpenAI /v1/audio/transcriptions multipart/form-data body."""
    boundary = f"----coordvoice{uuid.uuid4().hex}"
    parts = []
    fields = [("model", model), ("language", language), ("response_format", "json")]
    if prompt:
        fields.append(("prompt", prompt))
    for name, value in fields:
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
            f"{value}\r\n".encode("utf-8")
        )
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="speech.wav"\r\n'
        f"Content-Type: audio/wav\r\n\r\n".encode("utf-8")
        + wav_bytes
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return f"multipart/form-data; boundary={boundary}", b"".join(parts)


def tailnet_address(value):
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(addr in network for network in TAILNETS)


def configure_ice(interface):
    output = subprocess.run(
        ["ip", "-json", "address", "show", "dev", interface],
        check=True, capture_output=True, text=True, timeout=5,
    )
    addresses = [
        address["local"] for device in json.loads(output.stdout)
        for address in device["addr_info"] if tailnet_address(address["local"])
    ]
    if not addresses:
        raise ValueError("The selected interface has no Tailnet address.")

    # aioice has no interface selector. Restrict its candidate enumeration in
    # this dedicated process. No other client or SafeYOLO listener is patched.
    def host_addresses(use_ipv4, use_ipv6):
        return [
            address for address in addresses
            if (use_ipv6 if ":" in address else use_ipv4)
        ]

    aioice.ice.get_host_addresses = host_addresses


def tailnet_offer(sdp, allows=tailnet_address):
    kept = []
    for line in sdp.splitlines():
        if line.startswith("a=candidate:"):
            fields = line.split()
            if len(fields) < 8 or fields[2].lower() != "udp" or not allows(fields[4]):
                continue
        elif line == "a=end-of-candidates":
            # A browser can learn its VPN interface through an incoming ICE
            # check when it advertises only obfuscated local addresses.
            continue
        kept.append(line)
    return "\r\n".join(kept) + "\r\n"


# Generic computing/networking pronunciation defaults for Piper TTS.
# Written chat stays technically exact; only spoken audio uses these hints.
# Domain-specific or team terms belong in --pronunciation-file (JSON map).
DEFAULT_PRONUNCIATIONS = {
    "SafeYOLO": "Safe Yolo",
    "WebRTC": "Web R T C",
    "NATS": "nats",
    "SQLite": "sequel lite",
    "SQL": "sequel",
    "JSON": "jay-son",
    "YAML": "yammel",
    "TOML": "tommel",
    "API": "ay-pee-eye",
    "APIs": "ay-pee-eyes",
    "URL": "U R L",
    "URLs": "U R Ls",
    "URI": "you-are-eye",
    "HTTP": "H T T P",
    "HTTPS": "H T T P S",
    "TLS": "T L S",
    "SSL": "S S L",
    "TCP": "T C P",
    "UDP": "U D P",
    "DNS": "D N S",
    "SSH": "S S H",
    "VPN": "V P N",
    "CLI": "C L I",
    "UUID": "U U I D",
    "UUIDs": "U U I Ds",
    "GUID": "goo-id",
    "CORS": "cores",
    "OAuth": "oh-auth",
    "OAuth2": "oh-auth two",
    "stdout": "standard out",
    "stderr": "standard error",
    "stdin": "standard in",
    "localhost": "local host",
    "nginx": "engine X",
    "kubectl": "kube control",
    "chmod": "change mod",
    "sudo": "sue-doo",
    "regex": "rej-ex",
    "async": "ay-sink",
    "repo": "ree-po",
    "repos": "ree-pose",
    "config": "con-fig",
    "configs": "con-figs",
    "venv": "V env",
    "SHA-256": "shah 256",
    "SHA256": "shah 256",
    "SHA-1": "shah 1",
    "SHA1": "shah 1",
    "MD5": "M D 5",
    "RS256": "R S 256",
    "HS256": "H S 256",
    "ES256": "E S 256",
    "UTF-8": "U T F 8",
    "Base64": "base 64",
    "36KB": "36 kilobytes",
}

_SNAKE_IDENT_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9]*)_([A-Za-z0-9]+(?:_[A-Za-z0-9]+)*)\b")
_SIZE_UNIT_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s*(KB|MB|GB|ms)\b")
_UNIT_SPOKEN = {"KB": "kilobytes", "MB": "megabytes", "GB": "gigabytes", "ms": "milliseconds"}


class PronunciationLexicon:
    """Applies word-boundary pronunciation hints for TTS with mtime hot-reload."""

    def __init__(self, path=None, defaults=None):
        self.path = Path(path) if path else None
        self.defaults = dict(defaults or DEFAULT_PRONUNCIATIONS)
        self._mtime = None
        self._rules = []
        self._compile(self.defaults)
        self.reload_if_needed()

    def _compile(self, mapping):
        # Longer terms first so e.g. "OAuth2" matches before "OAuth", "APIs" before "API".
        items = sorted(
            ((str(k).strip(), str(v).strip()) for k, v in mapping.items() if str(k).strip() and str(v).strip()),
            key=lambda kv: len(kv[0]),
            reverse=True,
        )
        rules = []
        for term, spoken in items:
            # Case-sensitive for ALL-CAPS/mixed-case short tokens (<=3 chars) to avoid normal words;
            # case-insensitive for longer distinctive terms.
            flags = 0 if len(term) <= 3 and term.isupper() else re.IGNORECASE
            pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(term)}(?![A-Za-z0-9_])", flags)
            rules.append((pat, spoken))
        self._rules = rules

    def reload_if_needed(self):
        if self.path is None or not self.path.exists():
            return
        try:
            mtime = self.path.stat().st_mtime_ns
        except OSError:
            return
        if mtime == self._mtime:
            return
        try:
            custom = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(custom, dict):
                merged = dict(self.defaults)
                merged.update({str(k): str(v) for k, v in custom.items() if not str(k).startswith("_")})
                self._compile(merged)
                self._mtime = mtime
                LOG.info("Loaded %d pronunciation rules from %s", len(self._rules), self.path)
        except Exception:
            LOG.warning("Could not load pronunciation file %s", self.path, exc_info=True)

    def apply(self, text):
        self.reload_if_needed()
        s = _SIZE_UNIT_RE.sub(lambda m: f"{m.group(1)} {_UNIT_SPOKEN[m.group(2)]}", text)
        for pat, spoken in self._rules:
            s = pat.sub(spoken, s)
        # Convert snake_case identifiers like peer_b -> "peer b" after explicit rules.
        s = _SNAKE_IDENT_RE.sub(lambda m: f"{m.group(1)} {m.group(2).replace('_', ' ')}", s)
        return " ".join(s.split())


def speakable(text, lexicon=None):
    text = re.sub(r"(?ms)^ {0,3}(`{3,}|~{3,}).*?(?:^ {0,3}\1[^\n]*$|\Z)", " ", text)
    text = re.sub(r"(?m)^(?: {4}|\t).*?$", " ", text)
    text = re.sub(r"(`+)\S*?.*?\1", " ", text)
    text = re.sub(r"!?\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"https?://\S+|<[^>]+>", " ", text)
    # Never read opaque machine/request/work IDs or long hex tokens aloud.
    text = re.sub(r"\b(?:req|work|apr|ag|msg|rm|ev|flow|case|claim|eval|exch)-[0-9a-fA-F]{6,}\b", " ", text)
    text = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", " ", text)
    text = re.sub(r"\b[0-9a-fA-F]{12,}\b", " ", text)
    text = re.sub(r"\(\s*[,;:\s]*\)", " ", text)
    text = re.sub(r"[#*>|~`]", " ", text)
    text = re.sub(r"\s*[,;:]\s*([.)])", r"\1", text)
    cleaned = " ".join(text.split())
    if lexicon is not None and cleaned:
        cleaned = lexicon.apply(cleaned)
    cleaned = " ".join(cleaned.replace("_", " ").split())
    return cleaned


def _utc_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


_SPEAKER_PREFIX_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_-]{0,24}):\s+(.+)$", re.DOTALL)


def parse_voice_map(entries):
    mapping = {}
    for entry in entries or ():
        if "=" not in entry:
            raise ValueError(f"Invalid --voice-map {entry!r}; expected NAME=PATH")
        name, path = entry.split("=", 1)
        key = name.strip().lower()
        target = path.strip()
        if not key or not target:
            raise ValueError(f"Invalid --voice-map {entry!r}; expected NAME=PATH")
        mapping[key] = Path(target)
    return mapping


class Models:
    def __init__(
        self,
        whisper,
        voice,
        *,
        voice_map=None,
        stt_backend="whisper",
        beam_size=DEFAULT_WHISPER_BEAM_SIZE,
        prompt=None,
        parakeet_model=DEFAULT_PARAKEET_MODEL,
        parakeet_quantization=DEFAULT_PARAKEET_QUANTIZATION,
        stt_url=None,
        stt_model="whisper-1",
        stt_api_key=None,
        debug_wav_dir=None,
        log_jsonl=None,
        pronunciation_file=None,
    ):
        self.pronunciations = PronunciationLexicon(pronunciation_file)
        self.stt_backend = (stt_backend or "whisper").strip().lower()
        self.beam_size = max(1, int(beam_size))
        self.prompt = prompt.strip() if isinstance(prompt, str) and prompt.strip() else None
        self.stt_url = stt_url.strip() if isinstance(stt_url, str) and stt_url.strip() else None
        self.stt_model = stt_model or "whisper-1"
        self.stt_api_key = stt_api_key
        self.debug_wav_dir = Path(debug_wav_dir) if debug_wav_dir else None
        if self.debug_wav_dir is not None:
            self.debug_wav_dir.mkdir(parents=True, exist_ok=True)
        self.log_jsonl = Path(log_jsonl) if log_jsonl else None
        if self.log_jsonl is not None:
            self.log_jsonl.parent.mkdir(parents=True, exist_ok=True)
        self.stt = None
        self.parakeet = None
        if self.stt_backend == "parakeet":
            import onnx_asr
            self.parakeet = onnx_asr.load_model(parakeet_model, quantization=parakeet_quantization)
            LOG.info("Loaded Parakeet STT (%s, %s)", parakeet_model, parakeet_quantization)
        elif whisper:
            local_only = Path(str(whisper)).exists()
            self.stt = WhisperModel(str(whisper), device="cpu", compute_type="int8", local_files_only=local_only)
        elif not self.stt_url:
            raise ValueError("Either --whisper-model, --stt-backend parakeet, or --stt-url must be provided.")
        default_path = Path(str(voice)).resolve()
        self.tts = PiperVoice.load(str(voice), use_cuda=False)
        loaded_by_path = {default_path: self.tts}
        self.voices = {}
        for key, vpath in (voice_map or {}).items():
            resolved = Path(str(vpath)).resolve()
            if resolved not in loaded_by_path:
                loaded_by_path[resolved] = PiperVoice.load(str(vpath), use_cuda=False)
            self.voices[key.strip().lower()] = loaded_by_path[resolved]
            LOG.info("Mapped TTS voice %r -> %s", key.strip().lower(), vpath)
        self.recognition = asyncio.Lock()
        self.synthesis = asyncio.Lock()

    def resolve_voice(self, text, requested_voice=None):
        """Select a mapped Piper voice by explicit key or leading `Name:` prefix."""
        match = _SPEAKER_PREFIX_RE.match(text)
        if match:
            prefix_key = match.group(1).lower()
            if prefix_key in self.voices:
                return self.voices[prefix_key], prefix_key, match.group(2).strip()
        if isinstance(requested_voice, str):
            req_key = requested_voice.strip().lower()
            if req_key in self.voices:
                return self.voices[req_key], req_key, text
        return self.tts, "default", text

    def _transcribe_remote(self, samples):
        wav_bytes = encode_wav_bytes(samples)
        content_type, body = build_multipart_audio(
            wav_bytes, model=self.stt_model, language="en", prompt=self.prompt,
        )
        headers = {"Content-Type": content_type}
        if self.stt_api_key:
            headers["Authorization"] = f"Bearer {self.stt_api_key}"
        req = urllib.request.Request(self.stt_url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return str(payload.get("text") or "").strip()

    def _transcribe_local(self, samples):
        kwargs = {
            "language": "en",
            "beam_size": self.beam_size,
            "best_of": self.beam_size,
            "temperature": 0,
            "condition_on_previous_text": False,
            "vad_filter": True,
            "vad_parameters": {
                "threshold": 0.40,
                "min_speech_duration_ms": 150,
                "speech_pad_ms": 350,
            },
            "no_speech_threshold": MAX_NO_SPEECH_PROB,
            "log_prob_threshold": MIN_AVG_LOGPROB,
            "repetition_penalty": 1.15,
            "no_repeat_ngram_size": 3,
            "compression_ratio_threshold": 2.2,
        }
        if self.prompt:
            kwargs["initial_prompt"] = self.prompt
        segments, _ = self.stt.transcribe(samples, **kwargs)
        kept = []
        for segment in segments:
            text = segment.text.strip()
            if not text:
                continue
            no_speech = getattr(segment, "no_speech_prob", 0.0)
            avg_logprob = getattr(segment, "avg_logprob", 0.0)
            if no_speech >= MAX_NO_SPEECH_PROB or avg_logprob <= MIN_AVG_LOGPROB:
                LOG.info(
                    "Dropped low-confidence segment %r (no_speech=%.2f logprob=%.2f)",
                    text[:80], no_speech, avg_logprob,
                )
                continue
            kept.append(text)
        return " ".join(kept).strip()

    def _transcribe_parakeet(self, samples):
        result = self.parakeet.recognize(samples, sample_rate=RECORD_RATE)
        if isinstance(result, list):
            return " ".join(str(item).strip() for item in result if str(item).strip()).strip()
        return str(result or "").strip()

    def _transcribe_local_dispatch(self, samples):
        if self.parakeet is not None:
            return self._transcribe_parakeet(samples)
        return self._transcribe_local(samples)

    def record_event(self, event, **fields):
        if self.log_jsonl is None:
            return
        try:
            payload = {"ts": _utc_iso(), "event": event, **fields}
            with self.log_jsonl.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
        except OSError:
            LOG.warning("Could not append voice trace event", exc_info=True)

    def transcribe(self, audio):
        raw = audio.astype(np.float32) / 32768.0
        raw_peak = float(np.max(np.abs(raw))) if raw.size else 0.0
        raw_rms = float(np.sqrt(np.mean(raw * raw))) if raw.size else 0.0
        samples = normalize_audio(raw)
        if self.debug_wav_dir is not None and raw.size:
            stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{int((time.time() % 1) * 1000):03d}"
            (self.debug_wav_dir / f"{stamp}-raw.wav").write_bytes(encode_wav_bytes(raw))
            (self.debug_wav_dir / f"{stamp}-norm.wav").write_bytes(encode_wav_bytes(samples))
        t0 = time.monotonic()
        if self.stt_url:
            try:
                text = self._transcribe_remote(samples)
            except Exception:
                if self.stt is None and self.parakeet is None:
                    raise
                LOG.warning("Remote STT request failed; falling back to local STT", exc_info=True)
                text = self._transcribe_local_dispatch(samples)
        else:
            text = self._transcribe_local_dispatch(samples)
        dt = time.monotonic() - t0
        dur = raw.size / float(RECORD_RATE)
        backend = "remote" if self.stt_url else self.stt_backend
        LOG.info(
            "STT stats (%s): audio=%.2fs stt=%.2fs raw_peak=%.3f raw_rms=%.4f",
            backend, dur, dt, raw_peak, raw_rms,
        )
        self.record_event(
            "stt",
            backend=backend,
            audio_s=round(dur, 3),
            stt_s=round(dt, 3),
            raw_peak=round(raw_peak, 4),
            raw_rms=round(raw_rms, 5),
            chars=len(text),
        )
        return text

    def synthesize(self, text, *, voice=None, voice_label="default"):
        t0 = time.monotonic()
        tts = voice if voice is not None else self.tts
        resample = av.AudioResampler(format="s16", layout="mono", rate=PLAY_RATE)
        audio = bytearray()
        default_rate = getattr(getattr(tts, "config", None), "sample_rate", 22050)
        for chunk in tts.synthesize(text):
            raw = chunk.audio_int16_bytes if hasattr(chunk, "audio_int16_bytes") else bytes(chunk)
            rate = getattr(chunk, "sample_rate", default_rate)
            samples = np.frombuffer(raw, dtype=np.int16).reshape(1, -1)
            frame = av.AudioFrame.from_ndarray(samples, format="s16", layout="mono")
            frame.sample_rate = rate
            for converted in resample.resample(frame):
                audio.extend(bytes(converted.planes[0])[:converted.samples * 2])
        for converted in resample.resample(None):
            audio.extend(bytes(converted.planes[0])[:converted.samples * 2])
        dt = time.monotonic() - t0
        audio_s = len(audio) / float(PLAY_RATE * 2)
        LOG.info("TTS stats (%s): chars=%d tts=%.2fs audio=%.2fs", voice_label, len(text), dt, audio_s)
        self.record_event("tts", voice=voice_label, chars=len(text), tts_s=round(dt, 3), audio_s=round(audio_s, 3))
        return audio


_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")


def split_passages(text, *, first_max=220, max_chars=450):
    """Split text into sentence-aligned passages so TTS never pauses mid-sentence."""
    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(text.strip()) if s.strip()]
    if not sentences:
        return []
    passages = []
    current = ""
    limit = first_max
    for sentence in sentences:
        if len(sentence) > max_chars:
            if current:
                passages.append(current)
                current = ""
                limit = max_chars
            passages.extend(textwrap.wrap(sentence, width=max_chars))
            continue
        if not current:
            current = sentence
        elif len(current) + 1 + len(sentence) <= limit:
            current = f"{current} {sentence}"
        else:
            passages.append(current)
            current = sentence
            limit = max_chars
    if current:
        passages.append(current)
    return passages


def synthesize_chime(rate=PLAY_RATE):
    """Generate a warm ~600ms resonant bell 'bing' as 48kHz mono s16 PCM."""
    dur_s = 0.62
    n = int(rate * dur_s)
    t = np.arange(n, dtype=np.float32) / float(rate)

    def _bell(freq, start_s=0.0, amp=0.18, decay=4.2):
        ts = np.maximum(0.0, t - start_s)
        active = (t >= start_s).astype(np.float32)
        attack = np.minimum(1.0, ts / 0.008)
        env = active * attack * np.exp(-ts * decay)
        tone = (
            np.sin(2.0 * np.pi * freq * ts)
            + 0.30 * np.sin(2.0 * np.pi * (freq * 2.0) * ts) * np.exp(-ts * 4.0)
            + 0.12 * np.sin(2.0 * np.pi * (freq * 3.0) * ts) * np.exp(-ts * 8.0)
        )
        return tone * env * amp

    # Warm blooming bell chord: D5 -> A5 soft bloom with smooth fade-out tail
    mix = _bell(587.33, start_s=0.0, amp=0.17, decay=4.4) + _bell(880.00, start_s=0.055, amp=0.12, decay=4.8)
    fade = min(n, int(rate * 0.040))
    if fade > 0:
        mix[-fade:] *= np.linspace(1.0, 0.0, fade, dtype=np.float32)
    return np.clip(mix * 32767.0, -32768.0, 32767.0).astype(np.int16).tobytes()


class Speaker(AudioStreamTrack):
    def __init__(self):
        super().__init__()
        self.chunks = collections.deque()
        self.current = b""
        self.offset = 0
        self.started = None
        self.samples = 0

    def enqueue(self, pcm):
        if pcm:
            self.chunks.append(bytes(pcm))

    def clear(self):
        self.chunks.clear()
        self.current = b""
        self.offset = 0

    def is_playing(self):
        return self.offset < len(self.current) or bool(self.chunks)

    def queued_chunks(self):
        return len(self.chunks) + (1 if self.offset < len(self.current) else 0)

    def _pull(self, nbytes):
        out = bytearray()
        while len(out) < nbytes:
            if self.offset >= len(self.current):
                if not self.chunks:
                    break
                self.current = self.chunks.popleft()
                self.offset = 0
            take = min(nbytes - len(out), len(self.current) - self.offset)
            out.extend(self.current[self.offset:self.offset + take])
            self.offset += take
        return bytes(out)

    async def recv(self):
        if self.readyState != "live":
            raise MediaStreamError
        if self.started is None:
            self.started = time.monotonic()
        await asyncio.sleep(max(0, self.started + self.samples / PLAY_RATE - time.monotonic()))
        frame = av.AudioFrame(format="s16", layout="mono", samples=FRAME)
        block = self._pull(FRAME * 2)
        frame.planes[0].update(block.ljust(frame.planes[0].buffer_size, b"\0"))
        frame.sample_rate = PLAY_RATE
        frame.pts = self.samples
        frame.time_base = Fraction(1, PLAY_RATE)
        self.samples += FRAME
        return frame


class Call:
    def __init__(self, models):
        self.models = models
        self.peer = RTCPeerConnection(RTCConfiguration(iceServers=[], bundlePolicy=RTCBundlePolicy.MAX_BUNDLE))
        self.output = Speaker()
        self.channel = None
        self.audio = None
        self.speech_parts = []
        self.transcribing = False
        self.speaking = False
        self.stop_requested = False
        self.handsfree = False
        self.muted = False
        self.mute_vad_until = 0.0
        self.preroll = collections.deque()
        self.preroll_bytes = 0
        self.noise_floor = VAD_NOISE_FLOOR_INIT
        self.vad_active = False
        self.vad_speech_seconds = 0.0
        self.vad_onset_seconds = 0.0
        self.vad_silence_seconds = 0.0
        self.vad_total_seconds = 0.0
        self.tasks = set()
        self.updated = time.monotonic()
        self.peer.on("track", self.on_track)
        self.peer.on("datachannel", self.on_channel)

    def launch(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    def on_track(self, track):
        if track.kind == "audio":
            self.launch(self.consume(track))

    def on_channel(self, channel):
        if channel.label != "coord-voice" or self.channel is not None:
            channel.close()
            return
        self.channel = channel
        channel.on("message", self.receive)

    def send(self, kind, **properties):
        if self.channel is not None and self.channel.readyState == "open":
            self.channel.send(json.dumps(dict(type=kind, **properties)))

    def _clear_preroll(self):
        self.preroll.clear()
        self.preroll_bytes = 0

    def _append_preroll(self, chunk: bytes):
        self.preroll.append(chunk)
        self.preroll_bytes += len(chunk)
        while self.preroll and self.preroll_bytes > VAD_PREROLL_BYTES:
            old = self.preroll.popleft()
            self.preroll_bytes -= len(old)

    def _reset_vad(self):
        self.vad_active = False
        self.vad_speech_seconds = 0.0
        self.vad_onset_seconds = 0.0
        self.vad_silence_seconds = 0.0
        self.vad_total_seconds = 0.0
        self._clear_preroll()

    def receive(self, message):
        if not isinstance(message, str) or len(message) > 4000:
            return
        try:
            event = json.loads(message)
        except ValueError:
            return
        if not isinstance(event, dict):
            return
        kind = event.get("type")
        if kind == "handsfree":
            enabled = bool(event.get("enabled"))
            self.handsfree = enabled
            self.discard_recording()
            self._reset_vad()
            LOG.info("Hands-free mode %s (muted=%s)", "enabled" if self.handsfree else "disabled", self.muted)
            self.send("handsfree_state", enabled=self.handsfree, muted=self.muted)
        elif kind == "mute":
            self.muted = bool(event.get("muted"))
            if self.muted and self.vad_active:
                self.discard_recording()
                self._reset_vad()
            self.send("handsfree_state", enabled=self.handsfree, muted=self.muted)
        elif kind == "begin":
            if self.audio is None and not self.transcribing and not self.speaking:
                self._reset_vad()
                try:
                    self.audio = tempfile.TemporaryFile()
                except OSError:
                    self.send("error", message="The host could not start the recording.")
                else:
                    self.send("recording", auto=False)
            else:
                self.send("error", message="Wait for the current voice action to finish.")
        elif kind == "finish" and self.audio is not None and not self.transcribing:
            self.transcribing = True
            self.launch(self.finish(auto=False))
        elif kind == "cancel":
            self.discard_recording()
            self._reset_vad()
        elif kind == "stop_speaking":
            self.stop_requested = True
            self.output.clear()
        elif kind == "chime" and self.audio is None and not self.transcribing and not self.speaking:
            self.speaking = True
            self.launch(self.play_chime())
        elif kind in {"speak_part", "speak"} and self.audio is None and not self.transcribing and not self.speaking:
            text = event.get("text")
            if not isinstance(text, str):
                return
            self.speech_parts.append(text)
            if kind == "speak":
                raw_text = "".join(self.speech_parts)
                self.speech_parts.clear()
                requested_voice = event.get("voice") if isinstance(event.get("voice"), str) else None
                voice_obj, voice_label, stripped = self.models.resolve_voice(raw_text, requested_voice)
                if stripped.strip() in {"...", "…", "[chime]", "[ack]"}:
                    self.speaking = True
                    self.launch(self.play_chime())
                    return
                text = speakable(stripped, lexicon=self.models.pronunciations)
                if text:
                    self.speaking = True
                    self.launch(self.playback(text, voice=voice_obj, voice_label=voice_label))
                else:
                    self.send("error", message="There is no plain text to read aloud.")

    def discard_recording(self):
        audio, self.audio = self.audio, None
        if audio is not None:
            audio.close()

    def _feed_vad(self, chunk: bytes):
        if not self.handsfree or self.muted or self.transcribing or self.speaking:
            self._clear_preroll()
            return
        if time.monotonic() < self.mute_vad_until:
            self._clear_preroll()
            return
        if not chunk:
            return
        samples = np.frombuffer(chunk, dtype=np.int16).astype(np.float32) / 32768.0
        if not samples.size:
            return
        rms = float(np.sqrt(np.mean(samples * samples)))
        dt = samples.size / float(RECORD_RATE)

        speech_thresh = max(VAD_MIN_SPEECH_RMS, self.noise_floor * VAD_SPEECH_RATIO)
        silence_thresh = max(VAD_MIN_SILENCE_RMS, self.noise_floor * VAD_SILENCE_RATIO)

        if not self.vad_active:
            self._append_preroll(chunk)
            if rms < speech_thresh:
                # Track ambient room noise slowly when idle.
                self.noise_floor = min(
                    VAD_NOISE_FLOOR_MAX,
                    max(VAD_NOISE_FLOOR_MIN, self.noise_floor * 0.96 + rms * 0.04),
                )
            if rms >= speech_thresh:
                self.vad_onset_seconds += dt
                if self.vad_onset_seconds >= VAD_ONSET_SECONDS:
                    try:
                        self.audio = tempfile.TemporaryFile()
                        for pre in self.preroll:
                            self.audio.write(pre)
                    except OSError:
                        self.discard_recording()
                        self._reset_vad()
                        self.send("error", message="The host could not buffer hands-free audio.")
                        return
                    self._clear_preroll()
                    self.vad_active = True
                    self.vad_speech_seconds = self.vad_onset_seconds
                    self.vad_silence_seconds = 0.0
                    self.vad_total_seconds = self.vad_onset_seconds
                    LOG.info("Hands-free speech onset (rms=%.4f floor=%.4f thresh=%.4f)", rms, self.noise_floor, speech_thresh)
                    self.send("recording", auto=True)
            else:
                self.vad_onset_seconds = 0.0
            return

        # Currently buffering a hands-free utterance.
        if self.audio is None:
            self._reset_vad()
            return
        try:
            self.audio.write(chunk)
        except OSError:
            self.discard_recording()
            self._reset_vad()
            self.send("error", message="The host ran out of space for this recording.")
            return
        self.vad_total_seconds += dt
        if rms >= silence_thresh:
            self.vad_speech_seconds += dt
            self.vad_silence_seconds = 0.0
        else:
            self.vad_silence_seconds += dt

        if self.vad_silence_seconds >= VAD_SILENCE_SECONDS or self.vad_total_seconds >= VAD_MAX_UTTERANCE_SECONDS:
            enough_speech = self.vad_speech_seconds >= VAD_MIN_SPEECH_SECONDS
            self._reset_vad()
            if enough_speech:
                self.transcribing = True
                self.send("transcribing", auto=True)
                self.launch(self.finish(auto=True))
            else:
                self.discard_recording()
                self.send("handsfree_state", enabled=self.handsfree, muted=self.muted)

    async def consume(self, track):
        resample = av.AudioResampler(format="s16", layout="mono", rate=RECORD_RATE)
        with contextlib.suppress(MediaStreamError):
            while True:
                frame = await track.recv()
                if self.audio is None and not self.handsfree:
                    continue
                for sample in resample.resample(frame):
                    chunk = bytes(sample.planes[0])[:sample.samples * 2]
                    if self.handsfree and (self.vad_active or self.audio is None):
                        self._feed_vad(chunk)
                    elif self.audio is not None:
                        try:
                            self.audio.write(chunk)
                        except OSError:
                            self.discard_recording()
                            self.send("error", message="The host ran out of space for this recording.")

    async def finish(self, *, auto=False):
        try:
            if not auto:
                # RTP audio and the control message use separate channels.
                await asyncio.sleep(0.20)
            audio, self.audio = self.audio, None
            if audio is None:
                self.send("transcript", text="", auto=auto)
                return
            with audio:
                audio.seek(0)
                samples = np.fromfile(audio, dtype=np.int16)
            if not samples.size:
                self.send("transcript", text="", auto=auto)
                return
            async with self.models.recognition:
                text = await asyncio.to_thread(self.models.transcribe, samples)
            LOG.info("Transcribed (%s): %r", "handsfree" if auto else "ptt", text[:120])
            while len(text) > 4000:
                self.send("transcript_part", text=text[:4000], auto=auto)
                text = text[4000:]
            self.send("transcript", text=text, auto=auto)
        except Exception:
            LOG.exception("The host could not transcribe the recording")
            self.send("error", message="The host could not transcribe this recording.")
        finally:
            self.transcribing = False

    async def play_chime(self):
        self.stop_requested = False
        self.output.clear()
        try:
            self.send("speaking")
            self.output.enqueue(synthesize_chime())
            while (
                self.output.is_playing()
                and self.peer.connectionState == "connected"
                and not self.stop_requested
            ):
                await asyncio.sleep(0.03)
        except Exception:
            LOG.warning("Could not play acknowledgement chime", exc_info=True)
        finally:
            self.output.clear()
            self.speaking = False
            self.mute_vad_until = time.monotonic() + VAD_POST_TTS_GUARD_SECONDS
            self.send("spoken")

    async def playback(self, text, *, voice=None, voice_label="default"):
        self.stop_requested = False
        self.output.clear()
        try:
            self.send("speaking")
            # Split on sentence boundaries and pipeline synthesis ahead of playback
            # so there is zero mid-sentence cut and zero inter-chunk silence gap.
            for passage in split_passages(text):
                while (
                    self.output.queued_chunks() >= 2
                    and self.peer.connectionState == "connected"
                    and not self.stop_requested
                ):
                    await asyncio.sleep(0.05)
                if self.peer.connectionState != "connected" or self.stop_requested:
                    break
                async with self.models.synthesis:
                    if self.stop_requested:
                        break
                    pcm = bytes(
                        await asyncio.to_thread(
                            self.models.synthesize, passage, voice=voice, voice_label=voice_label,
                        )
                    )
                if self.peer.connectionState != "connected" or self.stop_requested:
                    break
                self.output.enqueue(pcm)
            while (
                self.output.is_playing()
                and self.peer.connectionState == "connected"
                and not self.stop_requested
            ):
                await asyncio.sleep(0.05)
        except Exception:
            self.send("error", message="The host could not speak this text.")
        finally:
            self.output.clear()
            self.speaking = False
            self.mute_vad_until = time.monotonic() + VAD_POST_TTS_GUARD_SECONDS
            self.send("spoken")

    async def answer(self, sdp):
        media = [line.split(None, 1)[0] for line in sdp.splitlines() if line.startswith("m=")]
        if sorted(media) != ["m=application", "m=audio"]:
            raise ValueError("A voice call requires one audio track and one control channel.")
        await self.peer.setRemoteDescription(RTCSessionDescription(sdp=tailnet_offer(sdp), type="offer"))
        self.peer.addTrack(self.output)
        await self.peer.setLocalDescription(await self.peer.createAnswer())
        description = self.peer.localDescription.sdp
        if "a=candidate:" not in description:
            raise ValueError("The host did not gather a Tailnet candidate.")
        return description

    async def close(self):
        self.discard_recording()
        self._reset_vad()
        self.output.stop()
        active = list(self.tasks)
        for task in active:
            task.cancel()
        await self.peer.close()
        await asyncio.gather(*active, return_exceptions=True)


class Voice:
    def __init__(self, models):
        self.models = models
        self.calls = {}
        self.connecting = set()

    async def dispose(self, key):
        call = self.calls.pop(key, None)
        if call is not None:
            await call.close()

    async def dispatch(self, request):
        owner = request["owner"]
        room = request["room"]
        operation = request["action"]
        if operation == "offer":
            if owner in self.connecting:
                return {"error": "This browser is already connecting to voice."}
            self.connecting.add(owner)
            call = Call(self.models)
            id = uuid.uuid4().hex
            key = (owner, room, id)
            try:
                sdp = await asyncio.wait_for(call.answer(request["sdp"]), 10)
            except Exception:
                await call.close()
                return {"error": "The host could not negotiate Tailnet audio."}
            finally:
                self.connecting.discard(owner)
            # A browser can move the mic between tabs and rooms. Wait until
            # the new offer is ready before closing its previous call.
            previous = [current for current in self.calls if current[0] == owner]
            self.calls[key] = call
            for current in previous:
                await self.dispose(current)
            return {"call": id, "type": "answer", "sdp": sdp}
        key = (owner, room, request["call"])
        call = self.calls.get(key)
        if call is None:
            return {"error": "This voice call ended. Connect voice again."}
        if operation == "close":
            await self.dispose(key)
        elif operation == "renew":
            call.updated = time.monotonic()
        else:
            return {"error": "Unknown voice action."}
        return {}

    async def expire(self):
        while True:
            await asyncio.sleep(2)
            for key, call in list(self.calls.items()):
                if time.monotonic() - call.updated > LEASE or call.peer.connectionState in {"closed", "failed"}:
                    await self.dispose(key)

    async def connection(self, reader, writer):
        try:
            source = await asyncio.wait_for(reader.readline(), 2)
            result = await self.dispatch(json.loads(source))
            writer.write(json.dumps(result).encode() + b"\n")
            await writer.drain()
        except (ValueError, KeyError, TypeError, TimeoutError, ConnectionError):
            return
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError):
                await writer.wait_closed()


async def serve(args):
    configure_ice(args.tailnet_interface)
    private = args.socket.parent
    private.mkdir(mode=0o700, exist_ok=True)
    metadata = private.stat()
    if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise ValueError("The voice socket directory must be owned by this user with mode 0700.")
    stt_api_key = os.environ.get(args.stt_api_key_env) if args.stt_api_key_env else None
    voice_map = parse_voice_map(args.voice_map)
    voice = Voice(
        Models(
            args.whisper_model,
            args.voice_model,
            voice_map=voice_map,
            stt_backend=args.stt_backend,
            beam_size=args.whisper_beam_size,
            prompt=args.whisper_prompt,
            parakeet_model=args.parakeet_model,
            parakeet_quantization=args.parakeet_quantization,
            stt_url=args.stt_url,
            stt_model=args.stt_model,
            stt_api_key=stt_api_key,
            debug_wav_dir=args.debug_wav_dir,
            log_jsonl=args.log_jsonl,
            pronunciation_file=args.pronunciation_file,
        )
    )
    # asyncio will replace a stale socket. Probe a live listener first.
    if args.socket.exists():
        try:
            _, writer = await asyncio.open_unix_connection(args.socket)
        except ConnectionRefusedError:
            pass
        else:
            writer.close()
            await writer.wait_closed()
            raise ValueError("A voice worker is already listening on this socket.")
    server = await asyncio.start_unix_server(voice.connection, path=args.socket, limit=MAX_REQUEST)
    args.socket.chmod(0o600)
    stop = asyncio.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(signum, stop.set)
    expiry = asyncio.create_task(voice.expire())
    LOG.info("Coord voice is ready.")
    try:
        async with server:
            await stop.wait()
    finally:
        expiry.cancel()
        await asyncio.gather(expiry, return_exceptions=True)
        for key in list(voice.calls):
            await voice.dispose(key)
        args.socket.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--voice-model", type=Path, required=True)
    parser.add_argument("--voice-map", action="append", default=[], help="Optional speaker=path.onnx voice mapping (repeatable)")
    parser.add_argument("--stt-backend", choices=("whisper", "parakeet"), default="whisper")
    parser.add_argument("--whisper-model", default=DEFAULT_WHISPER_MODEL)
    parser.add_argument("--whisper-beam-size", type=int, default=DEFAULT_WHISPER_BEAM_SIZE)
    parser.add_argument("--whisper-prompt", default=None)
    parser.add_argument("--parakeet-model", default=DEFAULT_PARAKEET_MODEL)
    parser.add_argument("--parakeet-quantization", default=DEFAULT_PARAKEET_QUANTIZATION)
    parser.add_argument("--stt-url", default=None)
    parser.add_argument("--stt-model", default="whisper-1")
    parser.add_argument("--stt-api-key-env", default=None)
    parser.add_argument("--debug-wav-dir", type=Path, default=None)
    parser.add_argument("--log-jsonl", type=Path, default=None)
    parser.add_argument("--pronunciation-file", type=Path, default=None, help="Optional JSON map of term -> spoken pronunciation for TTS (hot-reloaded)")
    parser.add_argument("--tailnet-interface", default="tailscale0")
    args = parser.parse_args()
    handler = logging.StreamHandler()
    formatter = logging.Formatter("%(asctime)s.%(msecs)03dZ %(message)s", "%Y-%m-%dT%H:%M:%S")
    formatter.converter = time.gmtime
    handler.setFormatter(formatter)
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    asyncio.run(serve(args))


if __name__ == "__main__":
    main()
