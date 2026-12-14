# Contributing to Yousecop-CyberMap-3D

Thank you for your interest in contributing to **Yousecop-CyberMap-3D**!

## Local Development Setup

```powershell
git clone https://github.com/Y0C3F/Yousecop-CyberMap-3D.git
cd Yousecop-CyberMap-3D
python -m http.server 8771 --bind 127.0.0.1
```

Open **http://127.0.0.1:8771** in your browser.

## How to Contribute

1. **Report a Bug**: Use the [Bug Report](.github/ISSUE_TEMPLATE/bug_report.md) template with reproduction steps and browser details.
2. **Request a Feature**: Use the [Feature Request](.github/ISSUE_TEMPLATE/feature_request.md) template.
3. **Submit a Pull Request**:
   - Fork the repository and create a descriptive branch (`feat/...` or `fix/...`).
   - Run syntax checks on modified JS files (`node --check assets/js/app.js assets/js/data.js`).
   - Verify 0 browser console errors across all 4 views (`3D Globe`, `2D Satellite`, `Multi-Source`, `SIEM Console`) and both themes (`ToolNova Night`, `Royal World`).
   - Fill out the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md).

## Code of Conduct

Please note that this project is released with a [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to abide by its terms.
