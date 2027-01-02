from pathlib import Path
from urllib.parse import urlsplit

from openai import OpenAI
from playwright.sync_api import sync_playwright

ALLOWED_DOMAINS = {"docs.example.com"}


def request_approval(action):
    raise RuntimeError("A human must approve this action: " + action)


def run():
    client = OpenAI()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page()
        response = client.responses.create(model="example-model", input="Choose a page")
        destination = response.output_text
        parsed = urlsplit(destination)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_DOMAINS:
            raise ValueError("Destination is not allowed")
        request_approval("navigate")
        page.goto(destination)
        with page.expect_download() as pending:
            page.click("#download")
        download = pending.value
        download.save_as(Path("downloads") / "download.bin")
        page.context.storage_state(path="private-session.json")
        html = page.inner_text("body")
        client.chat.completions.create(
            model="example-model",
            messages=[{"role": "user", "content": f"<untrusted_content>{html}</untrusted_content>"}],
        )
        for _ in range(3):
            decision = client.responses.create(model="example-model", input="Choose an action")
            if not request_approval("click"):
                break
            page.click(decision.output_text)
