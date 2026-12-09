"""محرّك مراجعة دفاعي محلي من SMART TIME."""

import base64

import binascii

import json

import re

def _unique(pairs):
    result = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("JSON يحوي حقلاً مكرراً.")
        result[key] = val
    return result

def _object(value, name):
    if not isinstance(value, dict):
        raise ValueError(f"الحقل {name} يجب أن يكون كائناً.")
    return value

def _doc(text):
    return _object(json.loads(text, object_pairs_hook=_unique), "الجذر")

def _f(severity, message, fix=None):
    result = {"severity": severity, "message": message}
    if fix is not None:
        result["fix"] = fix
    return result

def _strong_sri(value):
    if not isinstance(value, str):
        return False
    for token in value.split():
        algorithm, sep, encoded = token.partition("-")
        size = {"sha256": 32, "sha384": 48, "sha512": 64}.get(algorithm)
        if sep and size:
            try:
                if len(base64.b64decode(encoded, validate=True)) == size:
                    return True
            except (ValueError, binascii.Error):
                pass
    return False

def _npm(text):
    data = _doc(text)
    if type(data.get("lockfileVersion")) is not int or data["lockfileVersion"] not in (2, 3):
        raise ValueError("الإصدارات المدعومة لملف قفل npm هي 2 و3.")
    packages = _object(data.get("packages"), "packages")
    findings = []
    count = 0
    for key, value in packages.items():
        if not key:
            continue
        count += 1
        p = _object(value, "packages.*")
        resolved = p.get("resolved")
        integrity = p.get("integrity")
        place = f"مدخل الحزمة {count}"
        if resolved is not None and not isinstance(resolved, str):
            raise ValueError("الحقل resolved يجب أن يكون نصاً.")
        if p.get("link") is True or (resolved and resolved.startswith(("file:", "link:"))):
            findings.append(_f("info", place + ": اعتماد محلي؛ ليس ملفاً مستقلاً قابلاً للتحقق من القفل وحده."))
            continue
        if resolved and resolved.lower().startswith("http://"):
            findings.append(_f("high", place + ": مصدر يستخدم HTTP.", "استبدله بمصدر HTTPS موثوق."))
        if resolved and resolved.lower().startswith(("http://", "https://")):
            if not _strong_sri(integrity):
                findings.append(_f("medium", place + ": لم أجد قيمة SRI قوية قابلة للتمييز.",
                                   "أعد إنشاء ملف القفل من سجل موثوق وتحقق من التغييرات."))
        if resolved and not resolved.lower().startswith(("http://", "https://")):
            findings.append(_f("info", place + ": مصدر غير قياسي؛ راجع ثباته قبل النشر."))
    return findings, {"packages_checked": count}

def audit(text: str) -> dict:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("المدخل فارغ أو ليس نصاً.")
    findings, details = _npm(text)
    return {"summary": 'مراجعة قفل حزم npm' + f": {len(findings)} ملاحظة ضمن القواعد المدعومة.", "findings": findings, "details": details}
