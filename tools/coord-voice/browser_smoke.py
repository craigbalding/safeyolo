"""Optional Chrome regression using local models and a disposable signaling fixture.

Run with a Python environment containing voice requirements and Playwright's
Chromium. Pass the directory containing base.en and en_US-lessac-medium.onnx.
The browser routes test the shipped assets. The Rust listener tests cover the
real pairing, operator authorization, and Work mutations separately.
"""
import asyncio
import sys
import wave
from pathlib import Path
from tempfile import TemporaryDirectory

import aioice.ice
from playwright.async_api import async_playwright, expect
import voice

ASSETS = Path(__file__).resolve().parents[2] / "proxy/src/coord_rooms/task/web"

items = [
    dict(work_id="work-a", version=3, title="Review first", state="done", operator_task=True),
    dict(work_id="work-b", version=8, title="Review second", state="done", operator_task=True),
]
members = [dict(id="agent-alice", name="Alice"), dict(id="agent-bob", name="Bob")]
requests = []
reads = []
messages = []
calls = []
async def exercise(models_dir, temporary):
    model_path = Path(models_dir)
    models = voice.Models(model_path / "base.en", model_path / "en_US-lessac-medium.onnx")
    waveform = temporary / "speech.wav"
    with wave.open(str(waveform), "wb") as file:
        file.setnchannels(1)
        file.setsampwidth(2)
        file.setframerate(voice.PLAY_RATE)
        introduction = models.synthesize("Please check the workshop. Confirm the meeting time.")
        late_phrase = models.synthesize("The lighthouse is ready. Please check the lighthouse.")
        file.writeframes(introduction)
        file.writeframes(bytes(voice.PLAY_RATE * 2 * 31 - len(introduction)))
        file.writeframes(late_phrase)
    voice_worker = voice.Voice(models)
    addresses = aioice.ice.get_host_addresses(True, False)
    assert addresses
    # Use only the disposable test machine's address for this media session.
    aioice.ice.get_host_addresses = lambda use_ipv4, use_ipv6: addresses if use_ipv4 else []
    reorders = False
    needs_pairing = True
    async with async_playwright() as playwright:
        async with await playwright.chromium.launch(args=[
            "--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream",
            f"--use-file-for-fake-audio-capture={waveform}",
        ]) as browser:
            context = await browser.new_context(permissions=["microphone"], viewport={"width":390,"height":820})
            page = await context.new_page()
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))

            async def handle(route):
                nonlocal needs_pairing
                name = route.request.url.split("/coord-chat/", 1)[1].split("?")[0]
                value = route.request.post_data_json if route.request.method == "POST" else {}
                if name == "api/rooms":
                    return await route.fulfill(json=["build", "other"])
                if name == "api/pair":
                    needs_pairing = False
                    return await route.fulfill(json={})
                if name == "api/room":
                    return await route.fulfill(json={"members": list(reversed(members)) if reorders else members,
                        "work":list(reversed(items)) if reorders else items})
                if name == "api/work":
                    reads.append(value)
                    work = next(item for item in items if item["work_id"] == value["work_id"])
                    return await route.fulfill(json={
                        "title": work["title"], "selection":{"room_id":"rm-test", "work_id":work["work_id"],
                         "version":work["version"],"claim_generation":1,"context_generation":1,"target_generation":1,
                         "requirements_version":1,"state":"done"},
                        "can_decide":True,"summary":"Retained output for the workshop.",
                        "producer":{"id":"agent-alice"}, "evidence_refs": ["artifact:reviewed"],
                        "artifact":"UmV0YWluZWQgb3V0cHV0Lg=="})
                if name == "api/change":
                    requests.append(value)
                    if len(requests) == 1:
                        return await route.abort()
                    if needs_pairing:
                        return await route.fulfill(status=401, json={"error": "Pair this browser from the owning host."})
                    if value.get("intent", {}).get("reason") == "stale conflict":
                        return await route.fulfill(status=409, json={"error": "Work changed."})
                    return await route.fulfill(json={"work_id":"work-a","version":4,"operation_id":value["operation_id"]})
                if name == "api/message":
                    messages.append(value)
                    return await route.fulfill(json={"sequence": len(messages) + 1})
                if name == "api/history":
                    if value.get("wait"):
                        await asyncio.sleep(0.25)
                    if value.get("before") == 2:
                        return await route.fulfill(json={"messages":[{"sequence":1,"body":"Earlier message",
                            "sender_kind":"operator"}],"next_cursor":1})
                    if value.get("since") is None:
                        return await route.fulfill(json={"messages":[{"sequence":2,"body":"Most recent message",
                            "sender_kind":"operator"}],"next_cursor":2,"older":2})
                    return await route.fulfill(json={"messages":[],"next_cursor":2})
                if name == "api/voice":
                    calls.append(value["action"])
                    result = await voice_worker.dispatch(dict(value, owner="test-browser", room=value["room"]))
                    return await route.fulfill(status=409 if "error" in result else 200, json=result)
                content = {"":"text/html","task.js":"text/javascript","voice.js":"text/javascript","task.css":"text/css"}
                return await route.fulfill(path=ASSETS / (name or "index.html"), content_type=content[name])

            await page.route("http://127.0.0.1:8900/coord-chat/**", handle)
            await page.goto("http://127.0.0.1:8900/coord-chat/?room=build")
            await page.get_by_role("tab", name="Work").click()
            await expect(page.get_by_role("button", name="Review first · done")).to_be_visible()
            # Select the first Work after the server changes ordering. The old
            # displayed callback must still bind the first Work, not position 1.
            reorders = True
            await page.get_by_role("button", name="Review first · done").click()
            await expect(page.get_by_role("heading", name="Review first")).to_be_visible()
            assert reads[-1] == {"room":"build", "work_id":"work-a", "version":3}
            async with page.expect_download() as downloaded:
                await page.get_by_role("button", name="Download retained output").click()
            assert (await (await downloaded.value).path()).read_bytes() == b"Retained output."
            await page.get_by_label("Reason", exact=True).fill("Checked the result")
            await page.get_by_role("button", name="Record decision").click()
            await expect(page.get_by_role("button", name="Retry saved operation")).to_be_visible()
            await page.reload()
            await page.get_by_role("button", name="Retry saved operation").click()
            await expect(page.locator("#status")).to_contain_text("Pair this browser")
            await expect(page.get_by_role("button", name="Retry saved operation")).to_be_visible()
            await page.goto("http://127.0.0.1:8900/coord-chat/?room=build#new-pairing")
            await expect(page.locator("#status")).to_have_text("A saved operation is ready to retry.")
            await page.get_by_role("button", name="Retry saved operation").click()
            await expect(page.locator("#status")).to_have_text("Recorded Work work-a · Version 4")
            assert requests[0] == requests[1] == requests[2]
            # A canonical 409 rejection must clear recovery state so forms stay usable.
            await page.get_by_role("button", name="Review first · done").click()
            await page.get_by_label("Reason", exact=True).fill("stale conflict")
            await page.get_by_role("button", name="Record decision").click()
            await expect(page.locator("#status")).to_contain_text("Refresh before preparing a new decision.")
            await expect(page.get_by_role("button", name="Retry saved operation")).to_be_hidden()
            await expect(page.get_by_role("button", name="Record decision")).to_be_enabled()
            await page.get_by_label("Decision", exact=True).select_option("reassign")
            await page.get_by_label("New member", exact=True).select_option("agent-bob")
            await page.get_by_role("button", name="Confirm reassignment").click()
            await expect(page.locator("#status")).to_have_text("Recorded Work work-a · Version 4")
            assert requests[-1]["intent"]["member"]["id"] == "agent-bob"
            assert requests[-1]["intent"]["confirm_version"] == requests[-1]["intent"]["work"]["version"] == 3
            await page.get_by_role("tab", name="Chat & voice").click()
            await page.get_by_role("button", name="Load earlier messages").click()
            await expect(page.get_by_text("Earlier message", exact=True)).to_be_visible()
            assert await page.locator("#messages p").all_text_contents() == ["Earlier message", "Most recent message"]
            # Plain English starting with "Continue" sends to room chat; leading "/" command is blocked.
            await page.locator("#message-text").fill("/accept looks good")
            await page.get_by_role("button", name="Send message").click()
            await expect(page.locator("#voice-status")).to_contain_text("Use Prepare task action")
            assert not messages
            await page.locator("#message-text").fill("Continue with step two please")
            await page.get_by_role("button", name="Send message").click()
            await expect(page.locator("#voice-status")).to_have_text("Message sent.")
            assert messages[-1]["text"] == "Continue with step two please"
            long_message = "The workshop and all its details. " * 1000
            await page.locator("#message-text").fill(long_message)
            await page.get_by_role("button", name="Send message").click()
            await expect(page.locator("#message-text")).to_have_value("")
            assert messages[-1]["text"] == long_message
            await page.get_by_text("Voice & task options").click()
            await page.locator("#voice-mode").select_option("ptt")
            await page.locator("#review-draft").check()
            await page.get_by_role("button", name="Connect voice").click()
            try:
                await expect(page.get_by_role("button", name="Hold to talk")).to_be_enabled(timeout=20000)
            except Exception:
                print("voice status", await page.locator("#voice-status").inner_text(), calls, errors, flush=True)
                raise
            await page.get_by_role("button", name="Hold to talk").focus()
            await page.keyboard.down("Space")
            await expect(page.get_by_role("button", name="Recording…")).to_be_visible()
            await page.wait_for_timeout(36000)
            await expect(page.get_by_role("button", name="Recording…")).to_be_visible()
            await page.keyboard.up("Space")
            try:
                await expect(page.locator("#message-text")).not_to_have_value("", timeout=60000)
            except Exception:
                print("transcription status", await page.locator("#voice-status").inner_text(), errors, flush=True)
                raise
            transcript = await page.locator("#message-text").input_value()
            assert "workshop" in transcript.lower(), transcript
            assert "lighthouse" in transcript.lower(), transcript
            # Use the recognized transcript for the normal form. No submission
            # is made until the distinct Assign button is pressed.
            before = len(requests)
            await page.get_by_role("button", name="Use as task details").click()
            await expect(page.get_by_label("Details", exact=True)).to_have_value(transcript)
            await page.get_by_role("tab", name="Chat & voice").click()
            await page.locator("#message-text").fill("Task for Alice. Title Check the workshop. Details Confirm the meeting time.")
            await page.get_by_role("button", name="Prepare task action").click()
            await expect(page.get_by_label("Title", exact=True)).to_have_value("Check the workshop")
            assert len(requests) == before
            await page.get_by_role("button", name="Assign", exact=True).click()
            await expect(page.locator("#status")).to_have_text("Recorded Work work-a · Version 4")
            assert requests[-1]["intent"]["member"]["id"] == "agent-alice"
            await page.get_by_role("button", name="Review first · done").click()
            await page.get_by_role("button", name="Read summary aloud").click()
            await page.get_by_role("tab", name="Chat & voice").click()
            await expect(page.locator("#voice-status")).to_have_text("Playing audio from the host.")
            await expect(page.locator("#voice-status")).to_contain_text("Voice is connected.", timeout=15000)
            assert not errors, errors
            await page.get_by_role("button", name="Disconnect").click()
            await expect(page.locator("#voice-status")).to_have_text("Voice disconnected.")
            print("PASS Chromium snapshot binding, exact retry after reload, WebRTC playback, host STT, explicit task confirmation")
            for key in list(voice_worker.calls):
                await voice_worker.dispose(key)

if __name__ == "__main__":
    with TemporaryDirectory() as temporary:
        asyncio.run(exercise(sys.argv[1], Path(temporary)))
