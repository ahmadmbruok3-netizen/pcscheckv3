V3 PCs Check — browser edition

Deploy:
1. Extract this ZIP.
2. Upload the V3_PCs_Check folder to Netlify Drop: https://app.netlify.com/drop

Usage:
1. Open the deployed site in Chrome.
2. Press START SCAN, then ACCEPT.
3. On first use, Chrome requires you to choose a folder. The site cannot silently scan the whole device or bypass this permission.
4. The scanner checks names and reads supported text-based files (including Lua, JS, TXT and several script/config formats) up to 2 MB each.
5. Results show detected indicators and files that could not be fully inspected.

Privacy and limitations:
- File analysis is performed locally in the browser; files are not uploaded.
- This is a heuristic indicator scanner, not a full antivirus.
- A flagged result is not proof of malware; a clean result is not a guarantee of safety.
- Binary files, unsupported formats, and text files larger than 2 MB are not content-inspected.
