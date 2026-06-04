from __future__ import annotations

from pathlib import Path

import webview

from analyzer import AnalyzerApi


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    index_file = base_dir / "ui" / "index.html"
    api = AnalyzerApi()

    window = webview.create_window(
        "Flash Challenge Analyzer",
        url=index_file.as_uri(),
        js_api=api,
        width=1360,
        height=920,
        min_size=(1100, 760),
    )
    webview.start(debug=False)


if __name__ == "__main__":
    main()
