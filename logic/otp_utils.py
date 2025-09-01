import pyotp
import json

def enable_2fa_flow(context: dict):
    """Handles the entire logic for enabling 2FA."""
    db = context.get("db")
    currentUser = context.get("currentUser")
    User = db._db_manager.get_model_by_name("User")
    
    if not currentUser or currentUser.get("id") == "anonymous":
        return {"success": False, "error": "Authentication required"}

    user = db.find_one(User, {"id": currentUser["id"]})
    if user.get("two_factor_enabled"):
        return {"success": False, "error": "2FA already enabled"}

    # Generate a new random secret and provisioning URI
    secret = pyotp.random_base32()
    app_name = "TaskLang App" # In a real package, this would be configurable
    provisioning_uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=user.get("email"),
        issuer_name=app_name
    )
    
    # Generate backup codes
    backup_codes = [context["system"].generate_uuid() for _ in range(5)]
    
    db.update(User, user["id"], {
        "two_factor_secret": secret,
        "two_factor_backup_codes": json.dumps(backup_codes),
        "two_factor_setup_complete": False
    })
    
    return {
        "success": True,
        "message": "2FA setup initiated. Scan the QR code from the URI.",
        "provisioning_uri": provisioning_uri,
        "backup_codes": backup_codes
    }


def verify_2fa_flow(context: dict):
    """Handles the entire logic for verifying the 2FA setup."""
    db = context.get("db")
    email_primitive = context.get("email")
    currentUser = context.get("currentUser")
    body = context.get("body")
    User = db._db_manager.get_model_by_name("User")

    if not currentUser or currentUser.get("id") == "anonymous":
        return {"success": False, "error": "Authentication required"}
        
    user = db.find_one(User, {"id": currentUser["id"]})
    if user.get("two_factor_enabled"):
        return {"success": False, "error": "2FA already enabled"}
    if not user.get("two_factor_secret"):
        return {"success": False, "error": "Call enable-2fa first"}

    # Verify the code using pyotp
    totp = pyotp.TOTP(user["two_factor_secret"])
    if totp.verify(body.get("code")):
        db.update(User, user["id"], {"two_factor_enabled": True, "two_factor_setup_complete": True})
        app_name = "TaskLang App"
        email_primitive.send(user["email"], f"2FA Enabled - {app_name}", "Two-factor authentication has been enabled on your account.")
        return {"success": True, "message": "2FA successfully enabled!", "backup_codes": user["two_factor_backup_codes"]}
    
    return {"success": False, "message": "Invalid verification code"}