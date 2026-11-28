# Fortify: Password Security Analyzer

A Streamlit app that rates password strength, explains what is weak about a password, generates strong ones, and stores credentials in an encrypted local vault.

The strength score combines two things: **zxcvbn** (a pattern-based password estimator) and a **Random Forest classifier** I trained on 16 features extracted from each password.

Built with Python, scikit-learn, zxcvbn, Streamlit, Argon2 and AES-GCM.

## Features

- **Analyze:** overall score out of 100, strength level, the ML model's predicted class with probabilities, estimated guesses and crack times, and specific advice
- **Generate:** secure random passwords using Python's `secrets` module, with every character type guaranteed and the result shuffled
- **Vault:** an encrypted password store protected by a master password (details below)

## How the score works

```text
password -> 16 features -> Random Forest -> predicted class (0 to 4)
         -> zxcvbn      -> score (0 to 4)

final score = 0.75 x zxcvbn score + 0.25 x ML class (each scaled to 0-100)
```

Two caps apply afterwards: a password on the common-password list is capped at 25, and one with a keyboard pattern is capped at 60. Levels: under 25 Very Weak, under 45 Weak, under 65 Medium, under 85 Strong, otherwise Very Strong.

### The 16 features (`analyzer.py`)

| Feature | Meaning |
|---|---|
| `length` | Number of characters |
| `lower_count`, `upper_count`, `digit_count`, `symbol_count`, `space_count` | Count of each character type |
| `unique_count` | Number of distinct characters |
| `character_variety` | How many of the four types (lower, upper, digit, symbol) are used |
| `pool_entropy` | `length x log2(character pool size)`, the theoretical strength if every character were random |
| `shannon_entropy` | Entropy of the character frequencies, times length |
| `has_sequence` | Contains 4 or more characters in a row that ascend or descend (`abcd`, `4321`) |
| `has_keyboard_pattern` | Contains 4 or more characters along a keyboard row, forwards or backwards (`qwer`) |
| `has_repeated_block` | The same character repeated 4 or more times |
| `has_repeated_substring` | The whole password is one unit repeated (`abcabc`) |
| `looks_like_year` | Contains a year from 1900 to 2029 |
| `is_common` | Matches a small list of very common passwords, after reversing simple leetspeak substitutions |

## The model

| Item | Value |
|---|---|
| Dataset | PWLDS (Password Labelled Dataset) by Infinitode, from Hugging Face |
| Sample used | 50,000 passwords per class, 5 classes, 250,000 in total |
| Split | 80% train, 20% test, stratified, `random_state=42` |
| Classifier | `RandomForestClassifier(n_estimators=200, max_depth=15, min_samples_split=5, class_weight="balanced")` |

### Results

Evaluated on 50,000 held-out passwords (10,000 per class):

| Class | Precision | Recall | F1 |
|---|---|---|---|
| 0 | 1.00 | 1.00 | 1.00 |
| 1 | 0.98 | 0.97 | 0.97 |
| 2 | 0.86 | 0.95 | 0.90 |
| 3 | 0.93 | 0.84 | 0.88 |
| 4 | 1.00 | 1.00 | 1.00 |

**Overall accuracy: 95.03%.** Classes 0 and 4 are separated almost perfectly. Most of the errors are between classes 2 and 3.

![Confusion matrix](reports/confusion_matrix.png)

### Read this before trusting the number

The dataset is **synthetic**. Its documentation says the passwords were generated from predefined rules and patterns rather than collected from real users, and it does not fully explain how each strength label was assigned. A model trained on it may be learning the generator's rules, so 95.03% shows it can recover those labels, not that it can judge real-world passwords with that accuracy. That is one reason the final score also uses zxcvbn.

## The vault (`vault.py`)

- Key derived from the master password with **Argon2id** (19 MiB memory, 2 iterations, 1 lane) and a random 16-byte salt
- Entries encrypted with **AES-256-GCM** using a fresh random 12-byte nonce on every save; the salt is bound in as authenticated data
- Master password must be at least 12 characters
- Saves are written to a temporary file and then swapped in, so a crash cannot leave a half-written vault
- Locking the vault clears the entries and key from memory

This is a learning project. It has not been audited, and it is not a replacement for a proper password manager. Do not put real credentials in it. Never commit a `.vault` file.

## Setup

```bash
pip install -r requirements.txt

python download_dataset.py     # downloads the dataset into data/
python inspect_dataset.py      # optional: check columns (passwords are hidden)
python train_model.py          # trains the model, writes models/ and reports/

streamlit run app.py
```

`models/` and `data/` are not in this repository because they are large and are rebuilt by the scripts above.

## Project structure

```text
analyzer.py          feature extraction, zxcvbn blending, scoring, feedback
ml_model.py          model loading and prediction
train_model.py       sampling, training, evaluation, confusion matrix
generator.py         secure password generator
recommendations.py   improvement suggestions from the features
vault.py             encrypted password vault
app.py               Streamlit interface
download_dataset.py  fetches the dataset from Hugging Face
inspect_dataset.py   prints dataset structure without showing passwords
```

## Limitations

- Synthetic training data, so real-world performance is not measured
- The label rules are only partly documented, and the weaker classes lean on English words
- The common-password list in `analyzer.py` has only 15 entries; zxcvbn covers the rest
- No personal-information checks (names, birthdays) and no live cracking simulation
- Only precision, recall and accuracy on one split are reported, with no cross-validation or second dataset

## Possible next steps

- Test the model on passwords from a different, real-world source
- Add cross-validation and feature-importance plots
- Compare the ML class with zxcvbn's score and look at where they disagree
- Add automated tests for feature extraction and the vault

## Credits and license

Code: MIT License.

Dataset: PWLDS by Infinitode Pty Ltd (2024), licensed under CC BY 4.0, available at https://huggingface.co/datasets/InfinitodeLTD/PWLDS. The dataset itself is not redistributed in this repository.
