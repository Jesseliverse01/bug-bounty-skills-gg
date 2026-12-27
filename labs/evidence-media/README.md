# Evidence media lab

Local proof for `machine/evidence_media.py`: screenshot plus video
evidence with redacted metadata and a SHA256 manifest.

```bash
python3 labs/evidence-media/run.py
```

The lab serves one page on 127.0.0.1. The step number on the page
follows the frame query the capture sends, so the video frames move.
The URL carries a fake token and the server sends a fake session
header. The run checks the PNG magic bytes, the video (webm from
Playwright, mp4 from Chromium frames plus ffmpeg, or the frames
themselves when ffmpeg is missing), that neither fake secret reaches
`metadata.json` or `manifest.json`, and that every manifest hash
matches the file on disk. It also checks the scope gate refuses a
non-loopback URL without a scope file.

Which engine ran depends on the machine. Playwright is used when the
Python package is installed. Otherwise the tool drives a local
Chromium binary headless and says so in the manifest. Redaction covers
metadata only. A secret rendered on the page stays visible in the PNG
unless Playwright masks it with `--redact-selector`, so look at the
shot before sharing it.
