# PAM Shell Module (pam_shell)

A PAM module that allows authentication and account management through shell scripts, similar to pam_python or pam_lua but using shell scripts for maximum compatibility and simplicity.

## Features

- Execute shell scripts for PAM authentication, account management, session management, and password changes
- Bidirectional communication between PAM and scripts via stdin/stdout
- Support for user prompts through PAM's conversation function
- Comprehensive logging support
- Environment variable passing
- Support for standard PAM options (use_first_pass, try_first_pass, debug)

## Protocol

The module uses a hybrid approach combining standard shell exit codes with optional interactive commands:

### Initialization (PAM to Script via stdin)
```
FUNCTION=<pam_function>
USER=<username>
SERVICE=<service_name>
PASSWORD=<password>  # Only for auth function if available
END_INIT
```

### Interactive Commands (Script to PAM via stdout)
- `PROMPT:<message>` - Prompt user for input (user input will be sent directly to script's stdin)
- `MESSAGE:<message>` - Display informational message to user
- `LOG:<message>` - Log message via syslog
- `ERROR:<message>` - Log error message

### Exit Codes (Primary Result Method)
Scripts use standard exit codes to indicate the final PAM result:

- `0` = PAM_SUCCESS (authentication/operation successful)
- `1` = PAM_AUTH_ERR (authentication failed)
- `2` = PAM_ACCT_EXPIRED (account expired)
- `3` = PAM_USER_UNKNOWN (user not found)
- `4` = PAM_PERM_DENIED (permission denied)
- `5` = PAM_IGNORE (ignore this module)
- `6` = PAM_AUTHINFO_UNAVAIL (authentication info unavailable)
- `7` = PAM_CRED_INSUFFICIENT (insufficient credentials)
- `127` = Script not found/executable (treated as PAM_SYSTEM_ERR)
- Other codes = Treated as PAM_AUTH_ERR

### Interactive Flow Example
```bash
echo "PROMPT:Enter password:"
read password
if check_password "$password"; then
    echo "LOG:Authentication successful"
    exit 0
else
    echo "LOG:Authentication failed"
    exit 1
fi
```

## PAM Functions Supported

The module handles all standard PAM functions:

- `auth` - User authentication
- `cred_establish` - Establish user credentials  
- `cred_delete` - Delete user credentials
- `cred_reinit` - Reinitialize credentials
- `cred_refresh` - Refresh credentials
- `account` - Account validation
- `session_open` - Session setup
- `session_close` - Session cleanup  
- `password` - Password change
- `password_prelim` - Password change preliminary check
- `password_update` - Password change update

## Building and Installation

### Prerequisites
- GCC compiler
- PAM development headers (`libpam0g-dev` on Debian/Ubuntu, `pam-devel` on RHEL/CentOS)
- Make

### Build
```bash
make
```

### Install
```bash
sudo make install
```

This installs the module to `/lib/security/pam_shell.so`.

### Uninstall
```bash
sudo make uninstall
```

## Configuration

Add the module to your PAM configuration files. **Important**: For services like `su`, you typically need both `auth` and `account` lines.

### For SSH (`/etc/pam.d/sshd`)
```
auth    sufficient pam_shell.so script=/etc/pam_scripts/auth.sh
account sufficient pam_shell.so script=/etc/pam_scripts/auth.sh
```

### For SU (`/etc/pam.d/su`)
```
# SU requires both auth and account management
auth    sufficient pam_shell.so script=/etc/pam_scripts/auth.sh
account sufficient pam_shell.so script=/etc/pam_scripts/auth.sh
```

### For Login (`/etc/pam.d/login`)
```
auth    required    pam_shell.so script=/etc/pam_scripts/auth.sh
account required    pam_shell.so script=/etc/pam_scripts/auth.sh
session optional    pam_shell.so script=/etc/pam_scripts/auth.sh
```

### Advanced Configuration
```
auth    required    pam_shell.so script=/etc/pam_scripts/auth.sh debug try_first_pass
account sufficient pam_shell.so script=/etc/pam_scripts/auth.sh
session optional    pam_shell.so script=/etc/pam_scripts/auth.sh debug
```

### Module Arguments

- `script=<path>` - **Required**. Path to the shell script to execute
- `debug` - Enable debug logging to syslog
- `use_first_pass` - Use password from previous module, don't prompt if missing
- `try_first_pass` - Try password from previous module, prompt if missing/fails

## Environment Variables

The following environment variables are set when executing scripts:

- `PAM_FUNCTION` - The PAM function being called (auth, account, session_open, session_close, password)
- `PAM_USER` - The username
- `PAM_SERVICE` - The service name

## Script Examples

### Simple Authentication Script
```bash
#!/bin/bash

# Read initialization
while IFS='=' read -r key value; do
    case "$key" in
        "FUNCTION") PAM_FUNCTION="$value" ;;
        "USER") PAM_USER="$value" ;;
        "PASSWORD") PAM_PASSWORD="$value" ;;
        "END_INIT") break ;;
    esac
done

case "$PAM_FUNCTION" in
    "auth")
        if [ -z "$PAM_PASSWORD" ]; then
            echo "PROMPT:Password:"
            read PAM_PASSWORD
        fi
        
        if authenticate_user "$PAM_USER" "$PAM_PASSWORD"; then
            echo "LOG:Authentication successful for $PAM_USER"
            exit 0  # PAM_SUCCESS
        else
            echo "LOG:Authentication failed for $PAM_USER"
            exit 1  # PAM_AUTH_ERR
        fi
        ;;
    "cred_establish"|"cred_delete"|"cred_reinit"|"cred_refresh")
        exit 0  # PAM_SUCCESS
        ;;
    "account")
        if user_account_valid "$PAM_USER"; then
            exit 0  # PAM_SUCCESS
        else
            exit 3  # PAM_USER_UNKNOWN
        fi
        ;;
    *)
        exit 0  # Default success
        ;;
esac
```

### Database Authentication Example
```bash
#!/bin/bash

# Read input
while IFS='=' read -r key value; do
    case "$key" in
        "FUNCTION") PAM_FUNCTION="$value" ;;
        "USER") PAM_USER="$value" ;;
        "PASSWORD") PAM_PASSWORD="$value" ;;
        "END_INIT") break ;;
    esac
done

case "$PAM_FUNCTION" in
    "auth")
        if [ -z "$PAM_PASSWORD" ]; then
            echo "PROMPT:Password for $PAM_USER:"
            read PAM_PASSWORD
        fi
        
        # Query database (example with sqlite3)
        HASH=$(sqlite3 /etc/users.db "SELECT password_hash FROM users WHERE username='$PAM_USER';")
        
        if [ -n "$HASH" ] && check_password "$PAM_PASSWORD" "$HASH"; then
            echo "LOG:Authentication successful for $PAM_USER"
            exit 0  # PAM_SUCCESS
        elif [ -z "$HASH" ]; then
            echo "LOG:User $PAM_USER not found in database"
            exit 3  # PAM_USER_UNKNOWN
        else
            echo "LOG:Authentication failed for $PAM_USER"
            exit 1  # PAM_AUTH_ERR
        fi
        ;;
        
    "account")
        # Check if account exists and is enabled
        ENABLED=$(sqlite3 /etc/users.db "SELECT enabled FROM users WHERE username='$PAM_USER';")
        if [ "$ENABLED" = "1" ]; then
            exit 0  # PAM_SUCCESS
        elif [ -z "$ENABLED" ]; then
            exit 3  # PAM_USER_UNKNOWN
        else
            exit 4  # PAM_PERM_DENIED (disabled)
        fi
        ;;
        
    *)
        exit 0  # PAM_SUCCESS
        ;;
esac
```

## Security Considerations

1. **Script Permissions**: Ensure scripts have appropriate permissions (readable by root, not world-writable)
2. **Script Location**: Store scripts in secure directories (e.g., `/etc/pam_scripts/`)
3. **Input Validation**: Always validate input in your scripts
4. **Sensitive Data**: Be careful with password handling in scripts - avoid logging passwords
5. **Error Handling**: Implement proper error handling in scripts

## Debugging

Enable debug logging by adding `debug` to the module arguments:
```
auth required pam_shell.so script=/path/to/script.sh debug
```

Check syslog for debug messages:
```bash
sudo journalctl -f | grep pam_shell
# or
sudo tail -f /var/log/auth.log | grep pam_shell
```

## Troubleshooting

### Common Issues

1. **Script not found**: Ensure the script path is correct and accessible
2. **Permission denied**: Check script permissions (`chmod +x script.sh`)
3. **Script errors**: Check script syntax and test independently
4. **Communication issues**: Ensure script follows the protocol correctly

### Testing Scripts

Test your scripts independently:
```bash
echo -e "FUNCTION=auth\nUSER=testuser\nEND_INIT" | /path/to/your_script.sh
```

## License

This module is released under the same license as Linux-PAM.

## Contributing

When contributing:
1. Follow the existing code style
2. Test thoroughly with various PAM configurations
3. Update documentation for any protocol changes
4. Ensure scripts handle edge cases gracefully
