# Coord tasks, chat, and voice

Use this surface on the owning SafeYOLO instance. Work, task details, output,
and decisions are native Coord records. The browser uses the same operator
identity as the host CLI.

## Pair a browser

Use an instance that already shares Command Centre on your Tailnet. Run this command on the owning host for the selected instance.

```sh
safeyolo --instance-dir INSTANCE_ROOT coord task pair
```

Open the link in Chrome within ten minutes. It works once. On that browser,
return to the Coord page whenever you need it. The owning host keeps the
pairing until you revoke it. Pair again if your browser clears its site data.
The paired session grants access only to the Coord browser surface.

Run `safeyolo coord task sessions` on the same host to list browser sessions.
Run `safeyolo coord task revoke SESSION` to revoke one. Use the same instance
selection for these commands.

Links from other interfaces can use the paired browser address followed by
`?room=ROOM&voice=1`. Encode the room name as a URL component. This opens the
room's chat and voice section. The operator still chooses when to connect voice.

## Assign, review, and decide

Select a room and member, then enter a title and details. Coord commits the
assignment and details together. In **Work**, open an item to see its current
version, output references, and the agent's untrusted summary. Download the
retained artifact from the review when an agent attached it. Select a decision
and give the reason. To reassign, choose the new member and confirm. SafeYOLO
carries the reviewed version and asks you to review again if Work changed.
An existing command can keep running after an active claim changes.

In the CLI, use a display name to assign work and a displayed number to review
it. A number selects the exact item and version from that list.

```sh
safeyolo coord task create ROOM MEMBER TITLE DETAILS_FILE
safeyolo coord task review ROOM
```

Use `-` for the details file to read from standard input. If the reply is lost,
the CLI prints the command to retry the saved request. In the browser, use
**Retry saved operation**. Both send the original operation ID and payload.
If the Work changed before the request took effect, refresh and review it
before making a new decision.

If the browser asks you to pair again while it holds a saved change, open the
new pairing link in the same tab. Then choose **Retry saved operation** there.

Work notices start with operator tasks from this surface. Each browser keeps
its own notice preferences. In the CLI, `safeyolo coord task notices ROOM`
watches for notices. Add `mute` or `subscribe` and a member name, or omit the
name to choose from the displayed members.

## Add voice on the Linux owning host

The optional voice process uses a private socket at
`DATA_DIR/coord-voice/voice.sock` under the selected instance's configured
`data_dir`. Run the process on that host as the account that owns the instance.
It keeps the two speech models in memory. Audio uses WebRTC over the host's
Tailscale interface. The browser uses the existing Tailnet HTTPS address for
pairing, chat, and call setup. Keep the existing Tailnet access policy in force.

From a checkout containing this feature, use Python 3.12+ (`python3`) to install the voice
dependencies and download the two model files under your account. Set
`coord_instance_data` to the actual data directory of the running instance.
The download needs network access once. The voice process then loads the local
model files.

```sh
coord_instance_data="/path/to/selected/instance/data"
coord_voice_home="$HOME/.local/share/safeyolo-coord-voice"
mkdir -p "$coord_voice_home"
python3 -m venv "$coord_voice_home/venv"
"$coord_voice_home/venv/bin/python" -m pip install -r tools/coord-voice/requirements.txt
"$coord_voice_home/venv/bin/python" -c \
  'from faster_whisper.utils import download_model; import sys; download_model("Systran/faster-distil-whisper-medium.en", output_dir=sys.argv[1])' \
  "$coord_voice_home/distil-medium.en"
```

Download a Piper `.onnx` voice model (for example `en_GB-cori-medium` or
`en_US-lessac-medium`) into `"$coord_voice_home"` using `python -m piper.download_voices`
(or `piper_tts.download_voices` on `piper-tts` 1.9+).

Start the voice process in the foreground. It uses `tailscale0` by default.
Supply `--tailnet-interface` if Tailscale uses a different interface name.
Optional flags: `--stt-backend parakeet` (uses `onnx-asr[cpu,hub]` with
`nemo-parakeet-tdt-0.6b-v2` INT8 for fast CPU recognition without 30 s padding),
`--whisper-beam-size` (default `3`), `--whisper-prompt` (vocabulary hint string),
and `--stt-url` / `--stt-model` / `--stt-api-key-env` to offload speech-to-text
to an OpenAI-compatible `/v1/audio/transcriptions` endpoint with local fallback.

```sh
"$coord_voice_home/venv/bin/python" tools/coord-voice/voice.py \
  --socket "$coord_instance_data/coord-voice/voice.sock" \
  --whisper-model "$coord_voice_home/distil-medium.en" \
  --voice-model "$coord_voice_home/en_US-lessac-medium.onnx"
```

The process reports when voice is ready. Ctrl-C closes its calls and removes
the socket. The model files remain in the account's voice directory.

In Chrome, open **Chat & voice** and choose **Connect voice**, then allow the
microphone. **Hands-free (open mic)** is active by default: speak naturally and
the host endpoints your speech on silence, sends ordinary chat to the room, and
reads incoming agent replies aloud automatically. Use **Mute mic** (or your
Bluetooth headset play/pause button) to pause listening, or **Stop audio** to
interrupt playback. Switch **Mode** to **Push-to-talk (desktop)** to hold a
button or Spacebar and edit transcripts before sending. Spoken task commands
always hold for confirmation in the **Work** tab's form. Use **Load earlier
messages** to go back in retained room history.
