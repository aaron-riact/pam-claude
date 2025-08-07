#!/bin/bash

# Example PAM shell script using exit codes for results
# Exit codes:
# 0 = PAM_SUCCESS
# 1 = PAM_AUTH_ERR  
# 2 = PAM_ACCT_EXPIRED
# 3 = PAM_USER_UNKNOWN
# 4 = PAM_PERM_DENIED
# 5 = PAM_IGNORE
# 6 = PAM_AUTHINFO_UNAVAIL
# 7 = PAM_CRED_INSUFFICIENT

# Read initialization data
while IFS='=' read -r key value; do
    case "$key" in
        "FUNCTION") PAM_FUNCTION="$value" ;;
        "USER") PAM_USER="$value" ;;
        "SERVICE") PAM_SERVICE="$value" ;;
        "PASSWORD") PAM_PASSWORD="$value" ;;
        "END_INIT") break ;;
    esac
done

# Log the authentication attempt
echo "LOG:Processing $PAM_FUNCTION for user '$PAM_USER' on service '$PAM_SERVICE'"

# Function-specific logic
case "$PAM_FUNCTION" in
    "auth")
        # If no password provided, prompt for it
        if [ -z "$PAM_PASSWORD" ]; then
            echo "PROMPT:Password for $PAM_USER:"
            read PAM_PASSWORD
        fi
        
        # Example authentication logic
        if [ "$PAM_USER" = "testuser" ] && [ "$PAM_PASSWORD" = "testpass" ]; then
            echo "LOG:Authentication successful for user $PAM_USER"
            exit 0  # PAM_SUCCESS
        elif [ "$PAM_USER" = "admin" ]; then
            # Demonstrate prompting for additional information
            echo "PROMPT:Enter admin token:"
            read TOKEN
            if [ "$TOKEN" = "secret123" ]; then
                echo "LOG:Admin authentication successful"
                exit 0  # PAM_SUCCESS
            else
                echo "LOG:Admin authentication failed - invalid token"
                exit 1  # PAM_AUTH_ERR
            fi
        elif [ "$PAM_USER" = "unknown" ]; then
            echo "LOG:Unknown user $PAM_USER"
            exit 3  # PAM_USER_UNKNOWN
        else
            echo "LOG:Authentication failed for user $PAM_USER"
            exit 1  # PAM_AUTH_ERR
        fi
        ;;
        
    "cred_establish"|"cred_delete"|"cred_reinit"|"cred_refresh")
        # Credential management - typically just return success
        echo "LOG:Credential operation $PAM_FUNCTION for user $PAM_USER"
        exit 0  # PAM_SUCCESS
        ;;
        
    "account")
        # Account management - check if account is valid, not expired, etc.
        case "$PAM_USER" in
            "testuser"|"admin")
                echo "LOG:Account validation successful for $PAM_USER"
                exit 0  # PAM_SUCCESS
                ;;
            "disabled")
                echo "LOG:Account $PAM_USER is disabled"
                exit 4  # PAM_PERM_DENIED
                ;;
            "expired")
                echo "LOG:Account $PAM_USER has expired"
                exit 2  # PAM_ACCT_EXPIRED
                ;;
            *)
                echo "LOG:Unknown user $PAM_USER"
                exit 3  # PAM_USER_UNKNOWN
                ;;
        esac
        ;;
        
    "session_open")
        # Session opening - setup user environment, logging, etc.
        echo "LOG:Opening session for user $PAM_USER"
        echo "MESSAGE:Welcome $PAM_USER to $PAM_SERVICE!"
        
        # Could create session files, update last login, etc.
        # echo "$(date): Session opened for $PAM_USER" >> /tmp/pam_shell_sessions.log
        
        exit 0  # PAM_SUCCESS
        ;;
        
    "session_close")
        # Session closing - cleanup
        echo "LOG:Closing session for user $PAM_USER"
        
        # Could cleanup session files, update logout time, etc.
        # echo "$(date): Session closed for $PAM_USER" >> /tmp/pam_shell_sessions.log
        
        exit 0  # PAM_SUCCESS
        ;;
        
    "password"|"password_prelim"|"password_update")
        # Password changing
        if [ "$PAM_FUNCTION" = "password_prelim" ]; then
            # Preliminary check - verify current password
            echo "PROMPT:Current password:"
            read CURRENT_PASSWORD
            
            # Validate current password (simplified)
            if [ "$PAM_USER" = "testuser" ] && [ "$CURRENT_PASSWORD" = "testpass" ]; then
                exit 0  # PAM_SUCCESS
            else
                echo "LOG:Current password verification failed"
                exit 1  # PAM_AUTH_ERR
            fi
        else
            # Actual password update
            echo "PROMPT:New password:"
            read NEW_PASSWORD
            
            echo "PROMPT:Confirm new password:"
            read CONFIRM_PASSWORD
            
            if [ "$NEW_PASSWORD" = "$CONFIRM_PASSWORD" ] && [ -n "$NEW_PASSWORD" ]; then
                echo "LOG:Password changed successfully for $PAM_USER"
                echo "MESSAGE:Password changed successfully"
                exit 0  # PAM_SUCCESS
            else
                echo "LOG:Password change failed - passwords don't match"
                echo "MESSAGE:Passwords don't match or empty"
                exit 1  # PAM_AUTH_ERR
            fi
        fi
        ;;
        
    *)
        echo "ERROR:Unknown PAM function: $PAM_FUNCTION"
        exit 1  # PAM_AUTH_ERR
        ;;
esac
