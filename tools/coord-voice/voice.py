"""Host-only WebRTC audio for the paired Coord browser. No Coord API access."""

import argparse
import asyncio
import collections
import contextlib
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
import uuid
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
# ambient noise floor tuned for normal speech so room noise never triggers
# phantom transcripts.
VAD_MIN_SPEECH_RMS = 0.020
VAD_MIN_SILENCE_RMS = 0.011
VAD_SPEECH_RATIO = 3.2
VAD_SILENCE_RATIO = 1.7
VAD_NOISE_FLOOR_INIT = 0.005
VAD_NOISE_FLOOR_MIN = 0.002
VAD_NOISE_FLOOR_MAX = 0.025
VAD_ONSET_SECONDS = 0.18
VAD_SILENCE_SECONDS = 0.85
VAD_MIN_SPEECH_SECONDS = 0.40
VAD_MAX_UTTERANCE_SECONDS = 30.0
VAD_PREROLL_CHUNKS = 20
VAD_POST_TTS_GUARD_SECONDS = 0.45
MAX_NO_SPEECH_PROB = 0.45
MIN_AVG_LOGPROB = -0.75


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


def speakable(text):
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
    text = re.sub(r"[#*_>|~`]", " ", text)
    text = re.sub(r"\s*[,;:]\s*([.)])", r"\1", text)
    return " ".join(text.split())


class Models:
    def __init__(self, whisper, voice):
        local_only = Path(str(whisper)).exists()
        self.stt = WhisperModel(str(whisper), device="cpu", compute_type="int8", local_files_only=local_only)
        self.tts = PiperVoice.load(str(voice), use_cuda=False)
        self.recognition = asyncio.Lock()
        self.synthesis = asyncio.Lock()

    def transcribe(self, audio):
        samples = audio.astype(np.float32) / 32768
        segments, _ = self.stt.transcribe(
            samples, language="en", beam_size=1, best_of=1, temperature=0,
            condition_on_previous_text=False, vad_filter=True,
            vad_parameters={"threshold": 0.55, "min_speech_duration_ms": 250},
            no_speech_threshold=MAX_NO_SPEECH_PROB,
            log_prob_threshold=MIN_AVG_LOGPROB,
            repetition_penalty=1.15, no_repeat_ngram_size=3,
            compression_ratio_threshold=2.2,
        )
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

    def synthesize(self, text):
        resample = av.AudioResampler(format="s16", layout="mono", rate=PLAY_RATE)
        audio = bytearray()
        default_rate = getattr(getattr(self.tts, "config", None), "sample_rate", 22050)
        for chunk in self.tts.synthesize(text):
            raw = chunk.audio_int16_bytes if hasattr(chunk, "audio_int16_bytes") else bytes(chunk)
            rate = getattr(chunk, "sample_rate", default_rate)
            samples = np.frombuffer(raw, dtype=np.int16).reshape(1, -1)
            frame = av.AudioFrame.from_ndarray(samples, format="s16", layout="mono")
            frame.sample_rate = rate
            for converted in resample.resample(frame):
                audio.extend(bytes(converted.planes[0])[:converted.samples * 2])
        for converted in resample.resample(None):
            audio.extend(bytes(converted.planes[0])[:converted.samples * 2])
        return audio


class Speaker(AudioStreamTrack):
    def __init__(self):
        super().__init__()
        self.audio = b""
        self.offset = 0
        self.started = None
        self.samples = 0

    async def recv(self):
        if self.readyState != "live":
            raise MediaStreamError
        if self.started is None:
            self.started = time.monotonic()
        await asyncio.sleep(max(0, self.started + self.samples / PLAY_RATE - time.monotonic()))
        frame = av.AudioFrame(format="s16", layout="mono", samples=FRAME)
        block = self.audio[self.offset:self.offset + FRAME * 2]
        self.offset += len(block)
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
        self.preroll = collections.deque(maxlen=VAD_PREROLL_CHUNKS)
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

    def _reset_vad(self):
        self.vad_active = False
        self.vad_speech_seconds = 0.0
        self.vad_onset_seconds = 0.0
        self.vad_silence_seconds = 0.0
        self.vad_total_seconds = 0.0
        self.preroll.clear()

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
            self.output.audio = b""
            self.output.offset = 0
        elif kind in {"speak_part", "speak"} and self.audio is None and not self.transcribing and not self.speaking:
            text = event.get("text")
            if not isinstance(text, str):
                return
            self.speech_parts.append(text)
            if kind == "speak":
                text = speakable("".join(self.speech_parts))
                self.speech_parts.clear()
                if text:
                    self.speaking = True
                    self.launch(self.playback(text))
                else:
                    self.send("error", message="There is no plain text to read aloud.")

    def discard_recording(self):
        audio, self.audio = self.audio, None
        if audio is not None:
            audio.close()

    def _feed_vad(self, chunk: bytes):
        if not self.handsfree or self.muted or self.transcribing or self.speaking:
            self.preroll.clear()
            return
        if time.monotonic() < self.mute_vad_until:
            self.preroll.clear()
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
            self.preroll.append(chunk)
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
                    self.preroll.clear()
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

    async def playback(self, text):
        self.stop_requested = False
        try:
            self.send("speaking")
            # Synthesize a little at a time so long messages can start playing
            # promptly and each speaker stores only the audio it is playing.
            for passage in textwrap.wrap(text, width=500):
                if self.peer.connectionState != "connected" or self.stop_requested:
                    break
                async with self.models.synthesis:
                    if self.stop_requested:
                        break
                    self.output.audio = bytes(await asyncio.to_thread(self.models.synthesize, passage))
                    self.output.offset = 0
                while (
                    self.output.offset < len(self.output.audio)
                    and self.peer.connectionState == "connected"
                    and not self.stop_requested
                ):
                    await asyncio.sleep(0.05)
        except Exception:
            self.send("error", message="The host could not speak this text.")
        finally:
            self.output.audio = b""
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
    voice = Voice(Models(args.whisper_model, args.voice_model))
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
    parser.add_argument("--whisper-model", default="base.en")
    parser.add_argument("--tailnet-interface", default="tailscale0")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    asyncio.run(serve(args))


if __name__ == "__main__":
    main()
