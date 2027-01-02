from pathlib import Path

from openai import OpenAI
from playwright.sync_api import sync_playwright


def run():
    client = OpenAI()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page()
        response = client.responses.create(model="example-model", input="Choose a page")
        destination = response.output_text
        page.goto(destination)
        with page.expect_download() as pending:
            page.click("#download")
        download = pending.value
        download.save_as(Path("downloads") / download.suggested_filename)
        cookies = page.context.cookies()
        client.chat.completions.create(
            model="example-model",
            messages=[{"role": "user", "content": str(cookies)}],
        )
        html = page.inner_text("body")
        client.chat.completions.create(
            model="example-model",
            messages=[{"role": "user", "content": html}],
        )
        for _ in range(3):
            decision = client.responses.create(model="example-model", input="Choose an action")
            page.click(decision.output_text)
