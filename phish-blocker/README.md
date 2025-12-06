# Phish Blocker Chrome Extension

A Chrome extension that uses heuristics to detect and block potential phishing attempts.

## Features

- Detects suspicious URL patterns
- Identifies typosquatting attempts
- Checks for HTTPS usage
- Monitors form submissions for sensitive information
- Provides real-time blocking of suspicious websites
- Shows a history of blocked attempts

## Installation

1. Clone or download this repository
2. Open Chrome and go to `chrome://extensions/`
3. Enable "Developer mode" in the top right corner
4. Click "Load unpacked" and select the extension directory
5. The extension icon should appear in your Chrome toolbar

## How It Works

The extension uses several heuristics to detect potential phishing attempts:

1. **URL Pattern Analysis**: Checks for suspicious URL structures and patterns
2. **Domain Name Verification**: Detects typosquatting attempts using Levenshtein distance
3. **HTTPS Verification**: Ensures secure connections
4. **Form Field Analysis**: Monitors for suspicious form submissions

## Privacy

This extension:
- Only processes URLs and form data locally
- Does not send any data to external servers
- Does not collect or store personal information

## Contributing

Feel free to submit issues and enhancement requests! 