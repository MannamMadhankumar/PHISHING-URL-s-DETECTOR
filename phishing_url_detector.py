# phishing_detector_gui.py
import re
import socket
import requests
import numpy as np
import joblib
from urllib.parse import urlparse
import tkinter as tk
from tkinter import messagebox

# ---- Config / heuristics ----
SUSPICIOUS_TLDS = {"tk", "xyz", "top", "gq", "ml", "cf", "pw", "club", "work", "bid", "wang", "info"}
PHISHING_KEYWORDS = {"login", "secure", "verify", "update", "confirm", "bank", "account", "signin", "auth"}
POPULAR_BRANDS = {"facebook", "google", "paypal", "amazon", "netflix", "gmail", "youtube", "bank"}
LEET_MAP = str.maketrans("013457", "oieast")  # leet -> normal letters

# ---- Try loading ML model ----
try:
    model = joblib.load("phishing_model.pkl")
    MODEL_AVAILABLE = True
except Exception:
    model = None
    MODEL_AVAILABLE = False


# ---- Utility functions ----
def normalize_input_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return ""
    if not re.match(r"^https?://", url, re.I):
        return "http://" + url
    return url


def extract_domain_parts(url: str):
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc.lower()
        netloc = re.sub(r":\d+$", "", netloc)  # remove port if present
        labels = netloc.split(".")
        return netloc, labels
    except Exception:
        return "", []


def base_label_from_labels(labels):
    if not labels:
        return ""
    if len(labels) == 1:
        return labels[0]
    return labels[-2]


def is_ip_address(domain):
    return bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", domain))


def has_many_subdomains(labels):
    return len(labels) > 3


def looks_like_brand_impersonation(base_label):
    if not base_label:
        return False, ""
    normalized = base_label.translate(LEET_MAP)
    for brand in POPULAR_BRANDS:
        if brand in normalized and brand != normalized:
            return True, brand
    return False, ""


def is_domain_reachable(domain: str) -> bool:
    """Check if the domain exists by DNS and HTTP request."""
    try:
        socket.gethostbyname(domain)
        response = requests.head("http://" + domain, timeout=3)
        if response.status_code < 400:
            return True
    except Exception:
        return False
    return False


# ---- Feature extraction for ML ----
def extract_ml_features(url: str) -> np.ndarray:
    """Extract numeric features from URL for ML model."""
    url = url.lower()
    features = [
        len(url),                          # URL length
        url.count('.'),
        url.count('-'),
        url.count('@'),
        int(url.startswith("https")),
        int(any(tld in url for tld in SUSPICIOUS_TLDS)),
        int(any(kw in url for kw in PHISHING_KEYWORDS)),
        sum(c.isdigit() for c in url),
    ]
    return np.array(features).reshape(1, -1)


# ---- Rule-based phishing detection ----
def check_url_rules(raw_url: str):
    reasons = []
    url_raw = (raw_url or "").strip()
    if not url_raw:
        return "Invalid URL", ["No URL provided"], -1

    test_url = normalize_input_url(url_raw)
    if re.search(r"\s", test_url):
        return "Invalid URL", ["URL contains whitespace"], -1

    domain, labels = extract_domain_parts(test_url)
    if not domain:
        return "Invalid URL", ["Cannot parse domain"], -1

    if is_ip_address(domain):
        reasons.append("Domain is an IP address (suspicious)")

    if "@" in url_raw:
        reasons.append("Contains '@' symbol (often used to hide true destination)")

    if len(url_raw) > 75:
        reasons.append("URL is very long (>75 characters)")

    if has_many_subdomains(labels):
        reasons.append("Too many subdomains/dots (could hide real domain)")

    base = base_label_from_labels(labels)
    if "-" in base:
        reasons.append("Hyphen(s) in main domain label (often used by malicious sites)")

    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        reasons.append(f"Suspicious/rare top-level domain: .{tld}")

    url_lower = url_raw.lower()
    if any(kw in url_lower for kw in PHISHING_KEYWORDS):
        reasons.append("URL contains phishing-related keyword(s) like 'login', 'verify', 'secure'")

    if re.search(r"[0-9]{2,}", base):
        reasons.append("Numeric sequences in domain (possible obfuscation)")

    impersonation, brand = looks_like_brand_impersonation(base)
    if impersonation:
        reasons.append(f"Possible brand impersonation: appears to mimic '{brand}' (lookalike)")

    # Check if domain actually exists
    if not is_domain_reachable(domain):
        reasons.append("Domain does not seem to exist or is unreachable (may be fake)")

    score = len(reasons)
    if score == 0:
        label = "Safe"
    elif score <= 2:
        label = "Suspicious"
    else:
        label = "High Risk - Likely Phishing"

    return label, reasons, score


# ---- GUI actions ----
def analyze_url():
    url = entry.get().strip()
    label, reasons, score = check_url_rules(url)

    # Run ML model if available
    ml_result_text = ""
    if MODEL_AVAILABLE:
        try:
            X = extract_ml_features(url)
            prob = model.predict_proba(X)[0][1]
            ml_label = "Phishing" if prob > 0.5 else "Legitimate"
            ml_result_text = f"\nML Prediction: {ml_label} ({prob*100:.1f}% confidence)"
        except Exception as e:
            ml_result_text = f"\nML model error: {e}"
    else:
        ml_result_text = "\nML model not loaded."

    if label == "Invalid URL":
        messagebox.showerror("Invalid URL", "\n".join(reasons))
        result_label.config(text="Result: Invalid URL", fg="orange")
        details_text.delete(1.0, tk.END)
        if reasons:
            details_text.insert(tk.END, "Reasons:\n" + "\n".join(f"- {r}" for r in reasons))
        return

    color = "green" if label == "Safe" else ("orange" if label == "Suspicious" else "red")
    if label == "Safe":
        messagebox.showinfo("Result", f"✅ {label}{ml_result_text}")
    else:
        messagebox.showwarning("Result", f"{label}{ml_result_text}\n\nReasons:\n" + "\n".join(f"- {r}" for r in reasons))

    result_label.config(text=f"Result: {label}   (Score: {score})", fg=color)
    details_text.delete(1.0, tk.END)
    output = f"Rule-Based Result: {label} (Score: {score}){ml_result_text}\n"
    if reasons:
        output += "\nReasons:\n" + "\n".join(f"- {r}" for r in reasons)
    details_text.insert(tk.END, output)


def load_examples():
    examples = [
        "https://www.google.com",
        "http://faceb00k-login.tk/verify",
        "http://facebook-secure-login.ml",
        "http://goog1e-account-security.xyz",
        "http://www.bank-secure-login-verify.info@malicious.com",
        "http://192.168.0.100/login"
    ]
    current = entry.get().strip()
    try:
        idx = examples.index(current)
        idx = (idx + 1) % len(examples)
    except ValueError:
        idx = 0
    entry.delete(0, tk.END)
    entry.insert(0, examples[idx])


def clear_input():
    entry.delete(0, tk.END)
    result_label.config(text="Result:")
    details_text.delete(1.0, tk.END)


# ---- UI ----
root = tk.Tk()
root.title("Phishing URL Detector (with ML)")
root.geometry("840x500")
root.resizable(False, False)

tk.Label(root, text="🔒 Phishing URL Detector", font=("Helvetica", 16, "bold")).pack(pady=(10, 6))
tk.Label(root, text="Paste a URL and click Check URL. Use 'Load Example' to test samples.", font=("Arial", 11)).pack()

frame = tk.Frame(root)
frame.pack(pady=10)

tk.Label(frame, text="Enter URL:", font=("Arial", 12)).grid(row=0, column=0, sticky="w")
entry = tk.Entry(frame, width=70, font=("Arial", 12))
entry.grid(row=1, column=0, padx=(0, 10), pady=6)

btn_frame = tk.Frame(frame)
btn_frame.grid(row=1, column=1, sticky="n")
check_button = tk.Button(btn_frame, text="Check URL", width=14, command=analyze_url, bg="#2E8B57", fg="white")
check_button.pack(pady=(0, 6))
example_button = tk.Button(btn_frame, text="Load Example", width=14, command=load_examples)
example_button.pack(pady=(0, 6))
clear_button = tk.Button(btn_frame, text="Clear", width=14, command=clear_input)
clear_button.pack(pady=(0, 6))

result_label = tk.Label(root, text="Result:", font=("Arial", 13))
result_label.pack(pady=(10, 6))

details_text = tk.Text(root, height=12, width=100, wrap="word", font=("Arial", 11))
details_text.pack(padx=10, pady=(0, 10))

note = tk.Label(
    root,
    text="Note: Combines rule-based heuristics and optional ML model. "
         "Requires 'phishing_model.pkl' for ML prediction.",
    font=("Arial", 10)
)
note.pack(pady=(8, 6))

root.mainloop()