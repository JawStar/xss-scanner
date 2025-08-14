# Jaw XSS - Vulnerability Scanner

A powerful Python-based scanner to detect Reflected, Stored, and DOM-based XSS vulnerabilities.

## 🔧 Features
- Reflected XSS detection
- Stored XSS form testing
- DOM-based XSS using Selenium (optional)
- Outputs in TXT, JSON, and HTML formats

## 📦 Requirements
Install dependencies using:

```bash
pip install -r requirements.txt
```

## 🚀 Usage

```bash
python3 xss-scanner.py <target_url> <payload_file>
```

Example:

```bash
python3 xss-scanner.py https://testphp.vulnweb.com xss_payloads.txt
```

## 📄 Output
Results will be saved in the working directory in .txt, .json, and .html formats.

## 💻 Author
Made with 🖤 by JawStar (jawpent9999@proton.me)
