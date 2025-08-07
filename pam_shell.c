#define PAM_SM_AUTH
#define PAM_SM_ACCOUNT
#define PAM_SM_SESSION
#define PAM_SM_PASSWORD

#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <errno.h>
#include <syslog.h>
#include <signal.h>

#define MODULE_NAME "pam_shell"
#define MAX_SCRIPT_PATH 1024
#define MAX_BUFFER_SIZE 4096

/* Structure to hold module arguments */
struct pam_shell_config {
    char script_path[MAX_SCRIPT_PATH];
    int debug;
    int use_first_pass;
    int try_first_pass;
};

/* Convert shell exit codes to PAM return codes */
static int exit_code_to_pam(int exit_code) {
    switch (exit_code) {
        case 0: return PAM_SUCCESS;
        case 1: return PAM_AUTH_ERR;
        case 2: return PAM_ACCT_EXPIRED;
        case 3: return PAM_USER_UNKNOWN;
        case 4: return PAM_PERM_DENIED;
        case 5: return PAM_IGNORE;
        case 6: return PAM_AUTHINFO_UNAVAIL;
        case 7: return PAM_CRED_INSUFFICIENT;
        case 8: return PAM_CRED_ERR;
        case 9: return PAM_CRED_EXPIRED;
        case 10: return PAM_CRED_UNAVAIL;
        case 11: return PAM_MAXTRIES;
        case 12: return PAM_NEW_AUTHTOK_REQD;
        case 13: return PAM_SESSION_ERR;
        case 14: return PAM_SYSTEM_ERR;
        case 15: return PAM_SERVICE_ERR;
        default: return PAM_SYSTEM_ERR;
    }
}

/* Parse module arguments */
static int parse_args(pam_handle_t *pamh, int argc, const char **argv, 
                     struct pam_shell_config *config) {
    int i;
    
    /* Initialize defaults */
    memset(config, 0, sizeof(struct pam_shell_config));
    config->debug = 0;
    config->use_first_pass = 0;
    config->try_first_pass = 0;
    
    for (i = 0; i < argc; i++) {
        if (strncmp(argv[i], "script=", 7) == 0) {
            strncpy(config->script_path, argv[i] + 7, MAX_SCRIPT_PATH - 1);
            config->script_path[MAX_SCRIPT_PATH - 1] = '\0';
        } else if (strcmp(argv[i], "debug") == 0) {
            config->debug = 1;
        } else if (strcmp(argv[i], "use_first_pass") == 0) {
            config->use_first_pass = 1;
        } else if (strcmp(argv[i], "try_first_pass") == 0) {
            config->try_first_pass = 1;
        } else {
            pam_syslog(pamh, LOG_WARNING, "Unknown argument: %s", argv[i]);
        }
    }
    
    if (strlen(config->script_path) == 0) {
        pam_syslog(pamh, LOG_ERR, "No script path specified");
        return PAM_SERVICE_ERR;
    }
    
    return PAM_SUCCESS;
}

/* Execute script and handle communication */
static int execute_script(pam_handle_t *pamh, const char *script_path, 
                         const char *pam_function, const char *user,
                         const char *service, struct pam_shell_config *config) {
    pid_t pid;
    int pipe_to_script[2], pipe_from_script[2];
    int status, ret = PAM_SUCCESS;
    FILE *script_stdin, *script_stdout;
    char buffer[MAX_BUFFER_SIZE];
    const char *password = NULL;
    
    /* Create pipes */
    if (pipe(pipe_to_script) == -1 || pipe(pipe_from_script) == -1) {
        pam_syslog(pamh, LOG_ERR, "Failed to create pipes: %s", strerror(errno));
        return PAM_SYSTEM_ERR;
    }
    
    /* Fork and execute script */
    pid = fork();
    if (pid == -1) {
        pam_syslog(pamh, LOG_ERR, "Failed to fork: %s", strerror(errno));
        close(pipe_to_script[0]);
        close(pipe_to_script[1]);
        close(pipe_from_script[0]);
        close(pipe_from_script[1]);
        return PAM_SYSTEM_ERR;
    }
    
    if (pid == 0) {
        /* Child process - execute script */
        close(pipe_to_script[1]);
        close(pipe_from_script[0]);
        
        /* Redirect stdin and stdout */
        dup2(pipe_to_script[0], STDIN_FILENO);
        dup2(pipe_from_script[1], STDOUT_FILENO);
        
        close(pipe_to_script[0]);
        close(pipe_from_script[1]);
        
        /* Set environment variables */
        setenv("PAM_FUNCTION", pam_function, 1);
        setenv("PAM_USER", user ? user : "", 1);
        setenv("PAM_SERVICE", service ? service : "", 1);
        
        /* Execute script */
        execl("/bin/sh", "sh", script_path, NULL);
        exit(127); /* Should not reach here */
    }
    
    /* Parent process */
    close(pipe_to_script[0]);
    close(pipe_from_script[1]);
    
    script_stdin = fdopen(pipe_to_script[1], "w");
    script_stdout = fdopen(pipe_from_script[0], "r");
    
    if (!script_stdin || !script_stdout) {
        pam_syslog(pamh, LOG_ERR, "Failed to create file streams");
        if (script_stdin) fclose(script_stdin);
        if (script_stdout) fclose(script_stdout);
        kill(pid, SIGTERM);
        waitpid(pid, &status, 0);
        return PAM_SYSTEM_ERR;
    }
    
    /* Send initial data to script */
    fprintf(script_stdin, "FUNCTION=%s\n", pam_function);
    fprintf(script_stdin, "USER=%s\n", user ? user : "");
    fprintf(script_stdin, "SERVICE=%s\n", service ? service : "");
    
    /* Get password if needed for auth */
    if (strcmp(pam_function, "auth") == 0) {
        if (config->use_first_pass || config->try_first_pass) {
            pam_get_item(pamh, PAM_AUTHTOK, (const void **)&password);
        }
        
        if (password) {
            fprintf(script_stdin, "PASSWORD=%s\n", password);
        }
    }
    
    fprintf(script_stdin, "END_INIT\n");
    fflush(script_stdin);
    
    /* Communication loop - handle prompts and messages from script */
    while (fgets(buffer, sizeof(buffer), script_stdout)) {
        /* Remove newline */
        buffer[strcspn(buffer, "\n")] = 0;
        
        if (config->debug) {
            pam_syslog(pamh, LOG_DEBUG, "Script output: %s", buffer);
        }
        
        if (strncmp(buffer, "PROMPT:", 7) == 0) {
            /* Script wants to prompt user */
            char *prompt = buffer + 7;
            struct pam_message msg;
            const struct pam_message *msgp = &msg;
            struct pam_response *resp = NULL;
            struct pam_conv *conv;
            int conv_ret;
            
            /* Get conversation function */
            conv_ret = pam_get_item(pamh, PAM_CONV, (const void **)&conv);
            if (conv_ret != PAM_SUCCESS || !conv) {
                pam_syslog(pamh, LOG_ERR, "Failed to get conversation function");
                fprintf(script_stdin, "ERROR: No conversation function\n");
                fflush(script_stdin);
                continue;
            }
            
            /* Prepare message */
            msg.msg_style = PAM_PROMPT_ECHO_OFF; /* Assume password prompt */
            if (strstr(prompt, "assword") == NULL && strstr(prompt, "Password") == NULL) {
                msg.msg_style = PAM_PROMPT_ECHO_ON; /* Not a password */
            }
            msg.msg = prompt;
            
            /* Get user input */
            conv_ret = conv->conv(1, &msgp, &resp, conv->appdata_ptr);
            if (conv_ret == PAM_SUCCESS && resp && resp[0].resp) {
                fprintf(script_stdin, "%s\n", resp[0].resp);
                
                /* Clear and free response */
                memset(resp[0].resp, 0, strlen(resp[0].resp));
                free(resp[0].resp);
                free(resp);
            } else {
                fprintf(script_stdin, "\n");
            }
            fflush(script_stdin);
            
        } else if (strncmp(buffer, "MESSAGE:", 8) == 0) {
            /* Script wants to display a message */
            char *message = buffer + 8;
            struct pam_message msg;
            const struct pam_message *msgp = &msg;
            struct pam_response *resp = NULL;
            struct pam_conv *conv;
            int conv_ret;
            
            conv_ret = pam_get_item(pamh, PAM_CONV, (const void **)&conv);
            if (conv_ret == PAM_SUCCESS && conv) {
                msg.msg_style = PAM_TEXT_INFO;
                msg.msg = message;
                conv->conv(1, &msgp, &resp, conv->appdata_ptr);
                if (resp) {
                    if (resp[0].resp) free(resp[0].resp);
                    free(resp);
                }
            }
            
        } else if (strncmp(buffer, "ERROR:", 6) == 0) {
            pam_syslog(pamh, LOG_ERR, "Script error: %s", buffer + 6);
        } else if (strncmp(buffer, "LOG:", 4) == 0) {
            pam_syslog(pamh, LOG_INFO, "Script log: %s", buffer + 4);
        }
        /* Note: We no longer process SUCCESS/FAILURE/etc strings - we use exit codes */
    }
    
    /* Close streams and wait for script */
    fclose(script_stdin);
    fclose(script_stdout);
    
    waitpid(pid, &status, 0);
    
    /* Convert script exit code to PAM return code */
    if (WIFEXITED(status)) {
        int exit_code = WEXITSTATUS(status);
        ret = exit_code_to_pam(exit_code);
        
        if (config->debug) {
            pam_syslog(pamh, LOG_DEBUG, "Script exited with code %d (PAM code %d)", 
                       exit_code, ret);
        }
        
        /* Special handling for script not found */
        if (exit_code == 127) {
            pam_syslog(pamh, LOG_ERR, "Script not found or not executable: %s", script_path);
            ret = PAM_SYSTEM_ERR;
        }
    } else if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        pam_syslog(pamh, LOG_ERR, "Script killed by signal %d", sig);
        ret = PAM_SYSTEM_ERR;
    } else {
        pam_syslog(pamh, LOG_ERR, "Script terminated abnormally");
        ret = PAM_SYSTEM_ERR;
    }
    
    return ret;
}

/* PAM authentication function */
PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, 
                                  int argc, const char **argv) {
    struct pam_shell_config config;
    const char *user, *service;
    int ret;
    
    ret = parse_args(pamh, argc, argv, &config);
    if (ret != PAM_SUCCESS) {
        return ret;
    }
    
    /* Get user and service */
    pam_get_user(pamh, &user, NULL);
    pam_get_item(pamh, PAM_SERVICE, (const void **)&service);
    
    if (config.debug) {
        pam_syslog(pamh, LOG_DEBUG, "Authenticating user %s for service %s", 
                   user ? user : "(unknown)", service ? service : "(unknown)");
    }
    
    return execute_script(pamh, config.script_path, "auth", user, service, &config);
}

/* PAM account management function */
PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, 
                               int argc, const char **argv) {
    struct pam_shell_config config;
    const char *user, *service;
    int ret;
    
    ret = parse_args(pamh, argc, argv, &config);
    if (ret != PAM_SUCCESS) {
        return ret;
    }
    
    pam_get_user(pamh, &user, NULL);
    pam_get_item(pamh, PAM_SERVICE, (const void **)&service);
    
    return execute_script(pamh, config.script_path, "account", user, service, &config);
}

/* PAM session management function */
PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, 
                                  int argc, const char **argv) {
    struct pam_shell_config config;
    const char *user, *service;
    int ret;
    
    ret = parse_args(pamh, argc, argv, &config);
    if (ret != PAM_SUCCESS) {
        return ret;
    }
    
    pam_get_user(pamh, &user, NULL);
    pam_get_item(pamh, PAM_SERVICE, (const void **)&service);
    
    return execute_script(pamh, config.script_path, "session_open", user, service, &config);
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, 
                                   int argc, const char **argv) {
    struct pam_shell_config config;
    const char *user, *service;
    int ret;
    
    ret = parse_args(pamh, argc, argv, &config);
    if (ret != PAM_SUCCESS) {
        return ret;
    }
    
    pam_get_user(pamh, &user, NULL);
    pam_get_item(pamh, PAM_SERVICE, (const void **)&service);
    
    return execute_script(pamh, config.script_path, "session_close", user, service, &config);
}

/* PAM credential setting function */
PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, 
                             int argc, const char **argv) {
    struct pam_shell_config config;
    const char *user, *service;
    int ret;
    
    /* Parse arguments */
    ret = parse_args(pamh, argc, argv, &config);
    if (ret != PAM_SUCCESS) {
        return ret;
    }
    
    /* Get user and service */
    pam_get_user(pamh, &user, NULL);
    pam_get_item(pamh, PAM_SERVICE, (const void **)&service);
    
    if (config.debug) {
        pam_syslog(pamh, LOG_DEBUG, "Setting credentials for user %s, flags=%d", 
                   user ? user : "(unknown)", flags);
    }
    
    /* Determine the credential operation */
    const char *cred_function;
    if (flags & PAM_ESTABLISH_CRED) {
        cred_function = "cred_establish";
    } else if (flags & PAM_DELETE_CRED) {
        cred_function = "cred_delete";  
    } else if (flags & PAM_REINITIALIZE_CRED) {
        cred_function = "cred_reinit";
    } else if (flags & PAM_REFRESH_CRED) {
        cred_function = "cred_refresh";
    } else {
        cred_function = "cred_establish"; /* Default */
    }
    
    return execute_script(pamh, config.script_path, cred_function, user, service, &config);
}

/* PAM password changing function */
PAM_EXTERN int pam_sm_chauthtok(pam_handle_t *pamh, int flags, 
                               int argc, const char **argv) {
    struct pam_shell_config config;
    const char *user, *service;
    int ret;
    
    ret = parse_args(pamh, argc, argv, &config);
    if (ret != PAM_SUCCESS) {
        return ret;
    }
    
    pam_get_user(pamh, &user, NULL);
    pam_get_item(pamh, PAM_SERVICE, (const void **)&service);
    
    const char *pass_function;
    if (flags & PAM_PRELIM_CHECK) {
        pass_function = "password_prelim";
    } else if (flags & PAM_UPDATE_AUTHTOK) {
        pass_function = "password_update";
    } else {
        pass_function = "password";
    }
    
    return execute_script(pamh, config.script_path, pass_function, user, service, &config);
}
