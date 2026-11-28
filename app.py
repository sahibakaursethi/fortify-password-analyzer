
import streamlit as st
import os
from analyzer import analyze_password
from ml_model import predict_strength_details
from generator import generate_password
from recommendations import generate_recommendations
from vault import PasswordVault

st.set_page_config(
    page_title="Fortify - Password Security",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 Fortify")
st.caption("AI/ML Powered Password Security Analyzer")

if "vault" not in st.session_state:
    st.session_state.vault = None

if "generated_password" not in st.session_state:
    st.session_state.generated_password = ""

tab1, tab2, tab3 = st.tabs([
    "🔍 Analyze Password",
    "🔑 Generate Password",
    "🔒 Password Vault"
])

with tab1:
    st.header("Password Strength Analysis")
    password = st.text_input("Enter a password to analyze", type="password")

    if st.button("Analyze Password", key="analyze"):
        if not password:
            st.warning("Please enter a password.")
        else:
            try:
                ml_result = predict_strength_details(password)
                result = analyze_password(password, ml_result=ml_result)
                recommendations = generate_recommendations(result["features"])

                st.subheader("Analysis Results")

                col1, col2, col3 = st.columns(3)
                col1.metric("Overall Score", f'{result["score"]}/100')
                col2.metric("Strength Level", result["level"])
                col3.metric("ML Prediction", f'Class {ml_result["predicted_class"]}')

                st.progress(result["score"] / 100)

                st.subheader("ML Classification Probabilities")
                for label, probability in ml_result["probabilities"].items():
                    st.write(f"Class {label}: {probability * 100:.2f}%")

                st.subheader("Password Analysis")
                st.write("Estimated guesses:", f'{result["guesses"]:,}')
                st.write("Estimated crack times:", result["crack_times"])

                st.subheader("Recommendations")
                for recommendation in recommendations:
                    st.write("•", recommendation)

                if result["feedback"]:
                    st.subheader("Additional Feedback")
                    for feedback in result["feedback"]:
                        st.write("•", feedback)

            except Exception as error:
                st.error(f"Analysis failed: {error}")

with tab2:
    st.header("Secure Password Generator")
    length = st.slider("Password Length", min_value=8, max_value=64, value=16)

    if st.button("Generate Password"):
        st.session_state.generated_password = generate_password(length)

    if st.session_state.generated_password:
        st.text_input(
            "Generated Password",
            value=st.session_state.generated_password,
            type="password"
        )
        st.caption("Copy and store your password securely.")

with tab3:
    st.header("Encrypted Password Vault")

    if st.session_state.vault is None:
        st.subheader("Create or Unlock Your Vault")

        vault_path = st.text_input(
            "Vault file path",
            value="vault_data/passwords.vault"
        )

        create_tab, unlock_tab = st.tabs(["Create Vault", "Unlock Vault"])

        with create_tab:
            master_password = st.text_input(
                "Create Master Password",
                type="password",
                key="create_master"
            )
            confirm_password = st.text_input(
                "Confirm Master Password",
                type="password",
                key="confirm_master"
            )

            if st.button("Create Vault"):
                if not master_password:
                    st.warning("Enter a master password.")
                elif master_password != confirm_password:
                    st.error("Master passwords do not match.")
                else:
                    try:
                        os.makedirs(os.path.dirname(vault_path) or ".", exist_ok=True)
                        st.session_state.vault = PasswordVault.create(
                            vault_path, master_password
                        )
                        st.success("Vault created and unlocked successfully.")
                        st.rerun()
                    except Exception as error:
                        st.error(f"Could not create vault: {error}")

        with unlock_tab:
            unlock_password = st.text_input(
                "Master Password",
                type="password",
                key="unlock_master"
            )

            if st.button("Unlock Vault"):
                try:
                    st.session_state.vault = PasswordVault.unlock(
                        vault_path, unlock_password
                    )
                    st.success("Vault unlocked successfully.")
                    st.rerun()
                except Exception:
                    st.error("Unable to unlock vault. Check your password and vault file.")

    else:
        vault = st.session_state.vault
        st.success("Vault is unlocked.")

        if st.button("Lock Vault"):
            vault.lock()
            st.session_state.vault = None
            st.rerun()

        st.divider()
        st.subheader("Add New Credential")

        with st.form("add_credential"):
            website = st.text_input("Website or Application")
            username = st.text_input("Username or Email")
            saved_password = st.text_input("Password", type="password")
            notes = st.text_area("Notes")

            submitted = st.form_submit_button("Save Credential")

            if submitted:
                if not website or not username or not saved_password:
                    st.warning("Website, username and password are required.")
                else:
                    try:
                        vault.add_entry(website, username, saved_password, notes)
                        st.success("Credential saved successfully.")
                        st.rerun()
                    except Exception as error:
                        st.error(f"Could not save credential: {error}")

        st.divider()
        st.subheader("Saved Credentials")

        search_query = st.text_input("Search by website or username")
        entries = vault.search_entries(search_query) if search_query else vault.get_entries()

        if entries:
            for entry in entries:
                with st.expander(entry.get("website", "Saved Credential")):
                    st.write("Username:", entry.get("username", ""))
                    st.text_input(
                        "Saved Password",
                        value=entry.get("password", ""),
                        type="password",
                        key=f'password_{entry["id"]}'
                    )
                    if entry.get("notes"):
                        st.write("Notes:", entry["notes"])

                    if st.button("Delete Credential", key=f'delete_{entry["id"]}'):
                        vault.delete_entry(entry["id"])
                        st.success("Credential deleted.")
                        st.rerun()
        else:
            st.info("No saved credentials found.")
