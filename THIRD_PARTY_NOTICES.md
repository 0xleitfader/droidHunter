# Third-party notices

droidHunter integrates with or builds on the following projects. They remain subject to their own licenses and terms:

- [Aurora Store](https://gitlab.com/AuroraOSS/AuroraStore) and [GPlayApi](https://gitlab.com/AuroraOSS/gplayapi) — GPL-3.0-or-later projects used only by the optional downloader
- [OpenFirebase](https://github.com/Icex0/OpenFirebase) — optional extraction and Firebase-testing integration
- [TruffleHog](https://github.com/trufflesecurity/trufflehog) — optional secret detection
- [Androguard](https://github.com/androguard/androguard) — APK analysis library
- [FastAPI](https://github.com/fastapi/fastapi), [Uvicorn](https://github.com/encode/uvicorn), and [Pydantic](https://github.com/pydantic/pydantic) — API runtime
- [Express](https://github.com/expressjs/express) — static web server

The complete dependency versions are recorded in `backend/requirements.txt`, `web/package-lock.json`, and `aurora-downloader/build.gradle.kts`. The core scanner and web UI do not require the Aurora downloader. If you distribute a built downloader, comply with the GPL-3.0-or-later terms of its Aurora dependencies in addition to this repository's license and any applicable service terms.
