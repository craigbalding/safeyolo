#!/usr/bin/env bash
set -euo pipefail

# Generic host launcher for SafeYOLO Coord WebRTC voice (voice.py).
# Override any setting via COORD_* environment variables or trailing CLI flags.

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VH="${COORD_VOICE_HOME:-$HOME/.local/share/safeyolo-coord-voice}"
SOCKET="${COORD_VOICE_SOCKET:-$HOME/.safeyolo/data/coord-voice/voice.sock}"
VOICE_DIR="${COORD_VOICE_DIR:-$VH/voices}"
VOICE_NAME="${COORD_VOICE_NAME:-en_GB-cori-medium}"
VOICE_MODEL="${COORD_VOICE_MODEL:-$VOICE_DIR/${VOICE_NAME}.onnx}"
STT_BACKEND="${COORD_STT_BACKEND:-parakeet}"
PARAKEET_MODEL="${COORD_PARAKEET_MODEL:-nemo-parakeet-tdt-0.6b-v2}"
PARAKEET_QUANT="${COORD_PARAKEET_QUANT:-int8}"
WHISPER_MODEL="${COORD_WHISPER_MODEL:-Systran/faster-distil-whisper-medium.en}"
WHISPER_DIR="${COORD_WHISPER_DIR:-$VH/distil-medium.en}"
WHISPER_BEAM="${COORD_WHISPER_BEAM_SIZE:-3}"
WHISPER_PROMPT="${COORD_WHISPER_PROMPT:-}"
STT_URL="${COORD_STT_URL:-}"
STT_MODEL="${COORD_STT_MODEL:-whisper-1}"
STT_API_KEY_ENV="${COORD_STT_API_KEY_ENV:-}"
DEBUG_WAV_DIR="${COORD_DEBUG_WAV_DIR:-}"
LOG_JSONL="${COORD_VOICE_LOG_JSONL:-$VH/voice-trace.jsonl}"
PRONUNCIATION_FILE="${COORD_PRONUNCIATION_FILE:-}"
# Optional comma-separated speaker=path.onnx mappings (e.g. "alice=/path/a.onnx,bob=/path/b.onnx").
VOICE_MAP="${COORD_VOICE_MAP:-}"

mkdir -p "$VH" "$VOICE_DIR"
if [ ! -x "$VH/venv/bin/python" ]; then
  python3 -m venv "$VH/venv"
fi

if ! "$VH/venv/bin/python" -c "import aiortc, aioice, faster_whisper" >/dev/null 2>&1; then
  "$VH/venv/bin/pip" install -r "$DIR/requirements.txt"
fi

if [ ! -f "$VOICE_MODEL" ]; then
  echo "Downloading Piper voice ($VOICE_NAME) to $VOICE_DIR..."
  "$VH/venv/bin/python" -m piper.download_voices --download-dir "$VOICE_DIR" "$VOICE_NAME"
fi

if [ "$STT_BACKEND" = "parakeet" ]; then
  if ! "$VH/venv/bin/python" -c "import onnx_asr" >/dev/null 2>&1; then
    echo "Installing onnx-asr[cpu,hub] for Parakeet STT..."
    "$VH/venv/bin/pip" install "onnx-asr[cpu,hub]"
  fi
  ARGS=(
    --socket "$SOCKET"
    --stt-backend parakeet
    --parakeet-model "$PARAKEET_MODEL"
    --parakeet-quantization "$PARAKEET_QUANT"
    --voice-model "$VOICE_MODEL"
  )
else
  if [ ! -f "$WHISPER_DIR/model.bin" ]; then
    echo "Downloading Whisper model ($WHISPER_MODEL) to $WHISPER_DIR..."
    "$VH/venv/bin/python" -c 'from faster_whisper.utils import download_model; import sys; download_model(sys.argv[1], output_dir=sys.argv[2])' "$WHISPER_MODEL" "$WHISPER_DIR"
  fi
  ARGS=(
    --socket "$SOCKET"
    --stt-backend whisper
    --whisper-model "$WHISPER_DIR"
    --whisper-beam-size "$WHISPER_BEAM"
    --voice-model "$VOICE_MODEL"
  )
  if [ -n "$WHISPER_PROMPT" ]; then
    ARGS+=(--whisper-prompt "$WHISPER_PROMPT")
  fi
fi

if [ -n "$STT_URL" ]; then
  ARGS+=(--stt-url "$STT_URL" --stt-model "$STT_MODEL")
  if [ -n "$STT_API_KEY_ENV" ]; then
    ARGS+=(--stt-api-key-env "$STT_API_KEY_ENV")
  fi
fi

if [ -n "$DEBUG_WAV_DIR" ]; then
  ARGS+=(--debug-wav-dir "$DEBUG_WAV_DIR")
fi

if [ -n "$LOG_JSONL" ]; then
  ARGS+=(--log-jsonl "$LOG_JSONL")
fi

if [ -n "$PRONUNCIATION_FILE" ] && [ -f "$PRONUNCIATION_FILE" ]; then
  ARGS+=(--pronunciation-file "$PRONUNCIATION_FILE")
fi

if [ -n "$VOICE_MAP" ]; then
  IFS=',' read -r -a MAP_ENTRIES <<< "$VOICE_MAP"
  for entry in "${MAP_ENTRIES[@]}"; do
    if [ -n "$entry" ]; then
      ARGS+=(--voice-map "$entry")
    fi
  done
fi

exec "$VH/venv/bin/python" "$DIR/voice.py" "${ARGS[@]}" "$@"
