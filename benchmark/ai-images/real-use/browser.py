"""browser.py lobechat|codeserver|marimo PORT KEY SHOT: does the task in a real browser, through the published port."""
import sys, time
from playwright.sync_api import sync_playwright
app, port, key, shot = sys.argv[1:5]; url = f"http://127.0.0.1:{port}"
with sync_playwright() as p:
    b = p.chromium.launch(); g = b.new_page(viewport={"width": 1300, "height": 850}); g.set_default_timeout(30000)
    try:
        if app == "codeserver":
            g.goto(url); g.fill("input[type=password]", key); g.keyboard.press("Enter"); g.wait_for_selector(".monaco-workbench", timeout=45000); time.sleep(4)
            t = g.get_by_role("button", name="Yes, I trust"); t.first.click() if t.count() else None
            g.keyboard.press("F1"); g.keyboard.type("File: New Untitled Text File"); time.sleep(1.5); g.keyboard.press("Enter"); time.sleep(2); g.keyboard.type("hello from the browser"); time.sleep(1)
            g.keyboard.press("Control+s"); time.sleep(2); g.keyboard.press("Control+a"); g.keyboard.type("/home/coder/study.txt"); time.sleep(1); g.keyboard.press("Enter"); time.sleep(3)
            g.goto(url + "/?folder=/home/coder"); g.wait_for_selector(".monaco-workbench"); time.sleep(4); t = g.get_by_role("button", name="Yes, I trust"); t.first.click() if t.count() else None
            g.get_by_text("study.txt").first.dblclick(); g.get_by_text("hello from the browser").first.wait_for(); print("ok: a file was saved in the browser and read back after a reload")
        elif app == "marimo":
            g.goto(url + "/?file=/app/data/n.py"); g.locator(".cm-content").first.wait_for(timeout=45000); time.sleep(4); g.screenshot(path=shot + ".open.png")
            g.locator(".cm-content").first.click(); g.keyboard.press("Control+End"); g.keyboard.type("\nprint('product', 6 * 7)"); g.keyboard.press("Control+Enter"); g.get_by_text("product 42").first.wait_for()
            g.keyboard.press("Control+s"); time.sleep(3); g.reload(); g.get_by_text("print('product', 6 * 7)").first.wait_for(timeout=45000); print("ok: a notebook was changed, run and saved in the browser, and the change was there after a reload")
        else:
            g.goto(url + "/chat"); box = g.locator("textarea, [contenteditable=true]").last; box.wait_for(timeout=45000); time.sleep(4)
            g.get_by_text("gpt-5-mini").first.click(); time.sleep(2); g.screenshot(path=shot + ".menu.png"); g.locator("[role=menuitem]").filter(has_text="small").last.click(force=True); time.sleep(3)  # choose the local model in the menu
            box.click(); g.keyboard.type("What is the capital of France? Answer in one short sentence."); g.keyboard.press("Enter")
            g.get_by_text("Paris").first.wait_for(timeout=45000); print("ok: a question in the browser was answered:", g.get_by_text("Paris").first.inner_text()[:100])
    except Exception as e: print("failed:", type(e).__name__, str(e)[:250].replace("\n", " "))
    g.screenshot(path=shot); b.close()
