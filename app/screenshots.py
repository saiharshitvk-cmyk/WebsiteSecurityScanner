
import hashlib
import logging
from pathlib import Path

from playwright.sync_api import sync_playwright

from app.checks import validate_url


logger = logging.getLogger(__name__)

SCREENSHOT_DIR = (
    Path(__file__).resolve().parent.parent
    / "instance"
    / "screenshots"
)


def capture_screenshot(url):
    """Capture a screenshot of a validated public webpage."""

    valid, error = validate_url(url)

    if not valid:
        return None, error

    screenshot_name = hashlib.sha256(
        url.encode("utf-8")
    ).hexdigest() + ".png"

    screenshot_path = SCREENSHOT_DIR / screenshot_name

    try:
        SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            try:
                context = browser.new_context(
                    viewport={"width": 1280, "height": 800}
                )

                try:
                    page = context.new_page()

                    def validate_request(route):
                        request_url = route.request.url

                        if route.request.method != "GET":
                            route.abort()
                            return

                        request_valid, _ = validate_url(request_url)

                        if request_valid:
                            route.continue_()
                        else:
                            route.abort()

                    page.route("**/*", validate_request)

                    page.goto(
                        url,
                        wait_until="domcontentloaded",
                        timeout=20000,
                    )

                    page.screenshot(
                        path=str(screenshot_path),
                        full_page=False,
                    )

                finally:
                    context.close()

            finally:
                browser.close()

        logger.info("Screenshot successfully saved: %s", screenshot_path)

        return str(screenshot_path), None

    except Exception:
        logger.exception("Screenshot capture failed for target URL.")
        return None, "Screenshot capture failed."
