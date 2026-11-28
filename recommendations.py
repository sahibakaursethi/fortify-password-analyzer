
def generate_recommendations(features):
    recommendations = []

    if features["length"] < 12:
        recommendations.append("Increase your password length to at least 12 characters.")

    if features["lower_count"] == 0:
        recommendations.append("Include lowercase letters.")

    if features["upper_count"] == 0:
        recommendations.append("Include uppercase letters.")

    if features["digit_count"] == 0:
        recommendations.append("Include numbers.")

    if features["symbol_count"] == 0:
        recommendations.append("Include special characters such as @, #, or !.")

    if features["has_sequence"]:
        recommendations.append("Avoid predictable sequences such as abc or 123.")

    if features["has_keyboard_pattern"]:
        recommendations.append("Avoid keyboard patterns such as qwerty.")

    if features["has_repeated_block"] or features["has_repeated_substring"]:
        recommendations.append("Avoid repeating characters or character patterns.")

    if features["looks_like_year"]:
        recommendations.append("Avoid using predictable years in your password.")

    if features["is_common"]:
        recommendations.append("Avoid common or easily guessable passwords. Create a completely different password.")

    if not recommendations:
        recommendations.append("Your password meets the basic checks. Consider using a longer, unique passphrase for better protection.")

    return recommendations


if __name__ == "__main__":
    from analyzer import extract_features

    test_password = input("Enter a test password: ")
    features = extract_features(test_password)
    suggestions = generate_recommendations(features)

    print("\nPassword Improvement Suggestions")
    print("-------------------------")

    for suggestion in suggestions:
        print(">", suggestion)
