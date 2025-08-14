#!/usr/bin/env python3

import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, urljoin
from datetime import datetime
import sys
import os
import json

try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    SELENIUM_ENABLED = True
except ImportError:
    SELENIUM_ENABLED = False

def banner():
    print(r"""
     __        ___       __  __  ____   ____   ____  
     \ \      / / |__    |  \/  |/ ___| |  _ \ / ___| 
      \ \ /\ / /| '_ \   | |\/| | |  _  | | | | |     
       \ V  V / | | | |  | |  | | |_| | | |_| | |___  
        \_/\_/  |_| |_|  |_|  |_|\____| |____/ \____| 

             JAW-XSS - Vulnerability Scanner
             Author: JawStar | Version: 2.0
             Contact: jawpent9999@proton.me
    """)
    

def load_payloads(file_path):
    if not os.path.exists(file_path):
        print(f"[!] Payload file not found: {file_path}")
        sys.exit(1)
    with open(file_path, 'r', encoding='utf-8') as f:
        return [line.strip() for line in f if line.strip()]

def inject_payload(url, payload):
    parsed = urlparse(url)
    query = parse_qs(parsed.query)
    for param in query:
        query[param] = payload
    new_query = urlencode(query, doseq=True)
    return urlunparse(parsed._replace(query=new_query))

def is_payload_reflected(response, payload):
    return payload in response.text

def extract_forms(html):
    soup = BeautifulSoup(html, 'lxml')
    return soup.find_all('form')

def submit_form(url, form, payload):
    action = form.get('action') or url
    method = form.get('method', 'get').lower()
    inputs = form.find_all(['input', 'textarea'])
    data = {}
    for i in inputs:
        name = i.get('name')
        if name:
            data[name] = payload
    full_url = urljoin(url, action)
    if method == 'post':
        return requests.post(full_url, data=data)
    else:
        return requests.get(full_url, params=data)

def dom_xss_scan(url, payload):
    if not SELENIUM_ENABLED:
        print("[-] DOM XSS Skipped (Selenium not installed)")
        return False
    chrome_options = Options()
    chrome_options.add_argument("--headless")
    chrome_options.add_argument("--disable-gpu")
    driver = webdriver.Chrome(options=chrome_options)
    driver.get(inject_payload(url, payload))
    source = driver.page_source
    driver.quit()
    return payload in source

def write_output(results, base_name):
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    with open(f"{base_name}_{timestamp}.txt", "w", encoding="utf-8") as f:
        for r in results:
            f.write(r['type'] + " XSS Found:\n")
            f.write("  Payload: " + r['payload'] + "\n")
            f.write("  URL: " + r['url'] + "\n\n")
    with open(f"{base_name}_{timestamp}.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    with open(f"{base_name}_{timestamp}.html", "w", encoding="utf-8") as f:
        f.write("<html><body><h2>Jaw XSS Report</h2><ul>")
        for r in results:
            f.write(f"<li><strong>{r['type']} XSS</strong>: {r['payload']}<br>")
            f.write(f"<a href='{r['url']}'>{r['url']}</a></li><br>")
        f.write("</ul></body></html>")
    print(f"\n[✔] Results saved as: {base_name}_{timestamp}.txt/.json/.html")

def scan(url, payloads):
    print(f"[+] Scanning Target: {url}")
    results = []
    try:
        response = requests.get(url, timeout=5)
        forms = extract_forms(response.text)
    except Exception as e:
        print(f"[!] Request error: {e}")
        return
    for payload in payloads:
        test_url = inject_payload(url, payload)
        try:
            res = requests.get(test_url)
            if is_payload_reflected(res, payload):
                print(f"[!!] Reflected XSS Found: {payload}")
                results.append({'type': 'Reflected', 'url': test_url, 'payload': payload})
        except:
            pass
        if SELENIUM_ENABLED:
            try:
                if dom_xss_scan(url, payload):
                    print(f"[!!] DOM-Based XSS Found: {payload}")
                    results.append({'type': 'DOM', 'url': url, 'payload': payload})
            except:
                pass
    for form in forms:
        try:
            submit_form(url, form, payloads[0])
            print(f"[+] Submitted form to test for Stored XSS.")
        except:
            continue
    try:
        follow_up = requests.get(url)
        for payload in payloads:
            if payload in follow_up.text:
                print(f"[!!] Stored XSS Found: {payload}")
                results.append({'type': 'Stored', 'url': url, 'payload': payload})
    except:
        pass
    if results:
        write_output(results, "jawxss-results")
    else:
        print("[-] No XSS vulnerabilities detected.")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python3 xss-scanner.py <target_url> <payload_file>")
        sys.exit(1)
    banner()
    target_url = sys.argv[1]
    payload_file = sys.argv[2]
    payloads = load_payloads(payload_file)
    scan(target_url, payloads)
