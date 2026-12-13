import asyncio
from pathlib import Path
from aiohttp import ClientSession, WSMsgType, web
from playwright.async_api import async_playwright

base = "/_safeyolo_desktop/"
source = Path("proxy/src")
app = web.Application()
app.router.add_get(base, lambda _: web.FileResponse(source / "desktop_page.html"))
app.router.add_get(base + "page.js", lambda _: web.FileResponse(source / "desktop_page.js"))
app.router.add_get(base + "diagnostics", lambda _: web.json_response({
    "instance_name": "Guest verification",
    "agent": "GUI test",
    "observed_at": 1,
    "runtime": {"state": "running"},
    "guest": {"tcp": "accepted", "greeting": "valid"},
}))
app.router.add_get(base + "session", lambda _: web.json_response({"state": "open", "age_ms": 0}))

async def asset(request):
    path = request.match_info["path"]
    async with ClientSession() as session:
        async with session.get("http://127.0.0.1:6080/" + path) as response:
            return web.Response(status=response.status, body=await response.read(),
                                headers={"Content-Type": response.headers.get("Content-Type", "application/javascript")})

async def forward(source_socket, destination):
    async for message in source_socket:
        if message.type == WSMsgType.BINARY:
            await destination.send_bytes(message.data)
        elif message.type == WSMsgType.TEXT:
            await destination.send_str(message.data)

async def viewer(request):
    browser = web.WebSocketResponse(protocols=("binary",))
    await browser.prepare(request)
    async with ClientSession() as session:
        async with session.ws_connect("http://127.0.0.1:6080/websockify", protocols=("binary",)) as bridge:
            tasks = [asyncio.create_task(forward(browser, bridge)),
                     asyncio.create_task(forward(bridge, browser))]
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
    return browser

app.router.add_get(base + "assets/{attempt}/{path:.*}", asset)
app.router.add_get(base + "viewer", viewer)

async def main():
    runner = web.AppRunner(app)
    await runner.setup()
    try:
        site = web.TCPSite(runner, "127.0.0.1", 6077)
        await site.start()
        async with async_playwright() as tools:
            browser = await tools.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": 1440, "height": 780})
            await page.goto("http://127.0.0.1:6077" + base)
            await page.wait_for_function(
                "document.querySelector('#status').textContent === 'Desktop connected'")
            for width, height in [(1440, 780), (1000, 900), (390, 700), (1536, 864)]:
                await page.set_viewport_size({"width": width, "height": height})
                await page.wait_for_function(
                    "([w,h]) => { const c = document.querySelector('#screen canvas');"
                    " return c?.width === w && c.height === h; }",
                    arg=[width, height], timeout=10000)
                assert await page.locator("#screen canvas").bounding_box() == {
                    "x": 0, "y": 0, "width": width, "height": height}
                print(f"Framebuffer and viewport both {width}x{height}", flush=True)
            await browser.close()
    finally:
        await runner.cleanup()

asyncio.run(main())
