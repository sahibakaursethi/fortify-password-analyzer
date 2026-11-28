import re
from math import log2
from zxcvbn import zxcvbn

COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678",
    "qwerty", "abc123", "111111", "123123",
    "admin", "letmein", "welcome", "iloveyou",
    "passw0rd", "password1", "1234"
}

KEYBOARD_SEQS = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "!@#$%^&*()"
]

LEET_MAP = str.maketrans({
    "4": "a",
    "@": "a",
    "3": "e",
    "1": "l",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t",
    "8": "b"
})

def char_pool_size(pw):
    pool = 0
    if re.search(r"[a-z]", pw):
        pool += 26
    if re.search(r"[A-Z]", pw):
        pool += 26
    if re.search(r"[0-9]", pw):
        pool += 10
    if re.search(r"[^a-zA-Z0-9\s]", pw):
        pool += 32
    return pool if pool else 1


def entropy_pool_estimate(pw):
    pool = char_pool_size(pw)
    return log2(pool) * len(pw)


def shannon_entropy(pw):
    if not pw:
        return 0.0
    
    frequency = {}

    for char in pw:
        frequency[char] = frequency.get(char, 0) + 1

    entropy = 0.0
    length = len(pw)

    for count in frequency.values():
        probability = count / length
        entropy -= probability * log2(probability)

    return entropy * length

def has_sequence(pw, min_len=4):
    s = pw.lower()

    for i in range(len(s) - min_len + 1):
        chunk = s[i:i + min_len]
        ascending = all(
            ord(chunk[j + 1]) - ord(chunk[j]) == 1
            for j in range(len(chunk) - 1)
        )
        descending = all(
            ord(chunk[j]) - ord(chunk[j + 1]) == 1
            for j in range(len(chunk) - 1)
        )

        if ascending or descending:
            return True
        
    return False


def has_keyboard_pattern(pw, min_len=4):
    s = pw.lower()
    for sequence in KEYBOARD_SEQS:
        for i in range(len(sequence) - min_len + 1):
            pattern = sequence[i:i + min_len]

            if pattern in s or pattern[::-1] in s:
                return True

    return False


def has_repeated_char_block(pw, min_len=4):
    pattern = r"(.)\1{" + str(min_len - 1) + r",}"
    return re.search(pattern, pw) is not None

def has_repeated_substring(pw):
    length = len(pw)
    for size in range(2, length // 2 + 1):
        if length % size == 0:
            parts = [
                pw[i:i + size]
                for i in range(0, length, size)
            ]

            if all(part == parts[0] for part in parts):
                return True

    return False


def looks_like_year(pw):
    return re.search(
        r"(19\d{2}|20[0-2]\d)",
        pw
    ) is not None

def leet_normalize(pw):
    return pw.translate(LEET_MAP)

def is_common_password(pw):
    normalized = leet_normalize(pw.lower())
    return (
        pw.lower() in COMMON_PASSWORDS
        or normalized in COMMON_PASSWORDS
    )

FEATURE_COLUMNS = [
    "length",
    "lower_count",
    "upper_count",
    "digit_count",
    "symbol_count",
    "space_count",
    "unique_count",
    "character_variety",
    "pool_entropy",
    "shannon_entropy",
    "has_sequence",
    "has_keyboard_pattern",
    "has_repeated_block",
    "has_repeated_substring",
    "looks_like_year",
    "is_common"
]


def extract_features(pw):
    lower = sum(c.islower() for c in pw)
    upper = sum(c.isupper() for c in pw)
    digits = sum(c.isdigit() for c in pw)
    spaces = sum(c.isspace() for c in pw)
    symbols = sum(
        not c.isalnum() and not c.isspace()
        for c in pw
    )

    variety = sum([
        lower > 0,
        upper > 0,
        digits > 0,
        symbols > 0
    ])

    features = {
        "length": len(pw),
        "lower_count": lower,
        "upper_count": upper,
        "digit_count": digits,
        "symbol_count": symbols,
        "space_count": spaces,
        "unique_count": len(set(pw)),
        "character_variety": variety,
        "pool_entropy": entropy_pool_estimate(pw),
        "shannon_entropy": shannon_entropy(pw),
        "has_sequence": int(has_sequence(pw)),
        "has_keyboard_pattern": int(
            has_keyboard_pattern(pw)
        ),
        "has_repeated_block": int(
            has_repeated_char_block(pw)
        ),
        "has_repeated_substring": int(
            has_repeated_substring(pw)
        ),
        "looks_like_year": int(
            looks_like_year(pw)
        ),
        "is_common": int(
            is_common_password(pw)
        )
    }

    return features

def analyze_password(pw, ml_result=None):
    if not pw:
        return None

    if len(pw) > 72:
        raise ValueError(
            "Password must not exceed 72 characters."
        )

    features = extract_features(pw)
    z_result = zxcvbn(pw)
    z_score = z_result["score"] * 25

    if ml_result is not None:
        ml_score = (
            ml_result["predicted_class"] * 25
        )

        final_score = round(
            (0.75 * z_score) +
            (0.25 * ml_score)
        )

    else:
        ml_score = None
        final_score = z_score

    if features["is_common"]:
        final_score = min(final_score, 25)

    if features["has_keyboard_pattern"]:
        final_score = min(final_score, 60)

    final_score = max(
        0,
        min(100, final_score)
    )

    if final_score < 25:
        level = "Very Weak"

    elif final_score < 45:
        level = "Weak"

    elif final_score < 65:
        level = "Medium"

    elif final_score < 85:
        level = "Strong"

    else:
        level = "Very Strong"

    feedback = []

    if features["length"] < 12:
        feedback.append(
            "Use a longer password (12+ characters)."
        )

    if features["character_variety"] < 3:
        feedback.append(
            "Improve character variety."
        )

    if features["is_common"]:
        feedback.append(
            "Avoid commonly used passwords."
        )

    if features["has_sequence"]:
        feedback.append(
            "Avoid sequential character patterns."
        )

    if features["has_keyboard_pattern"]:
        feedback.append(
            "Avoid predictable keyboard patterns."
        )

    if features["has_repeated_block"]:
        feedback.append(
            "Avoid repeated characters."
        )

    if features["has_repeated_substring"]:
        feedback.append(
            "Avoid repeated substrings."
        )

    if features["looks_like_year"]:
        feedback.append(
            "Avoid using years or personal dates."
        )

    if z_result["feedback"]["warning"]:

        feedback.append(
            z_result["feedback"]["warning"]
        )

    feedback.extend(
        z_result["feedback"]["suggestions"]
    )

    if not feedback:

        feedback.append(
            "Good password structure. Keep it unique."
        )

    report = {
        "score": final_score,
        "level": level,
        "zxcvbn_score": z_result["score"],
        "ml_score": ml_score,
        "guesses": z_result["guesses"],
        "crack_times": z_result["crack_times_display"],
        "features": features,
        "feedback": list(dict.fromkeys(feedback)),
        "is_common": features["is_common"],
        "has_sequence": features["has_sequence"],
        "has_keyboard_pattern": features["has_keyboard_pattern"],
        "has_repeated_block": features["has_repeated_block"],
        "has_repeated_substring": features["has_repeated_substring"],
        "looks_like_year": features["looks_like_year"]
    }

    return report
