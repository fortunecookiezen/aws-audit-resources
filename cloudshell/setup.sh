#!/usr/bin/env bash
# cloudshell/setup.sh
# Setup script for AWS CloudShell environment
mkdir -p ~/bin ~/.bashrc.d

cat <<'EOF' >> ~/.bashrc.d/bashrc
# ~/.bashrc.d/bashrc
# This file is sourced by ~/.bashrc to set up the environment for AWS CloudShell
# shell functions
parse_git_branch() {
        git branch 2> /dev/null | sed -e '/^[^*]/d' -e 's/* \(.*\)/ (\1)/'
}
get_aws_region() {
        if [[ -v AWS_REGION ]]; then
                echo $AWS_REGION
        fi
}

# who uses nano? what kind of children are we raising?
export EDITOR=`which vi`

export PS1="[\u@\h \W]\e[1;32m\$(parse_git_branch)\e[0m \e[1;33m\$(get_aws_region)\e[0m $ "
PATH=$PATH:$HOME/.local/bin:$HOME/bin

export PATH
EOF

for file in ~/.bashrc.d/*; do
    if [[ -f $file ]]; then
        echo "Sourcing $file"
        . "$file"
    fi
done

if [[ -f ~/.zshrc ]]; then
    echo "Zsh configuration file found, moving it."
    mv ~/.zshrc ~/.zshrc.bak
    echo "Zsh configuration file backed up to ~/.zshrc.bak" 
else
    echo "No Zsh configuration file found, skipping."
fi
# Create a new .zshrc file with the necessary configurations
cat <<'EOF' >> ~/.zshrc
# Amazon Q pre block. Keep at the top of this file.
[[ -f "${HOME}/.local/share/amazon-q/shell/zshrc.pre.zsh" ]] && builtin source "${HOME}/.local/share/amazon-q/shell/zshrc.pre.zsh"

# completion
autoload -U compinit
zstyle ':completion:*:descriptions' format '%U%B%d%b%u'
zstyle ':completion:*:warnings' format '%BSorry, no matches for: %d%b'
compinit

#allow tab completion in the middle of a word
setopt COMPLETE_IN_WORD

# allow # comments in pasted commands, as bash does
setopt interactivecomments

# ~/bin holds audit-report (see scripts/README.md)
export PATH="$PATH:$HOME/.local/bin:$HOME/bin"

# correction
setopt correctall prompt_subst

# a function
parse_git_branch() {
     git branch 2> /dev/null | sed -e '/^[^*]/d' -e 's/* \(.*\)/ (\1)/'
}

get_region() {
    if [[ -v AWS_REGION ]]; then
        echo $AWS_REGION
    fi
}

# destroys aws credentials in the shell
destroy_aws_role_profile() {
 for i in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN;
 do
    unset $i;
 done
}

# allows you to easily assume role and export credentials to the shell.
# The session name is $AUDIT_SESSION_NAME if set (<auditor>-<YYYYMMDD>), else
# $USER-<YYYYMMDD>; in CloudShell $USER is always "cloudshell-user", so set
# AUDIT_SESSION_NAME there to show in CloudTrail who made each call.
assume_aws_role() {
    session=$(aws sts assume-role --role-arn ${1:?"role arn must be specified"} \
    --role-session-name "${AUDIT_SESSION_NAME:-${USER}-$(date -u +%Y%m%d)}" --query "Credentials.[AccessKeyId, SecretAccessKey, SessionToken"] | jq -r ".[]")
    keys=(${(f)session}) #creates an array from the javascript output
    access_key=$keys[1]
    secret_key=$keys[2]
    session_token=$keys[3]
    export AWS_ACCESS_KEY_ID=$access_key
    export AWS_SECRET_ACCESS_KEY=$secret_key
    export AWS_SESSION_TOKEN=$session_token
}

autoload -Uz compinit && compinit
autoload bashcompinit && bashcompinit
complete -C '/usr/local/bin/aws_completer' aws

# actual prompt
PROMPT='[%n@%m] %c %F{green}$(parse_git_branch)%f %F{214}$(get_region)%f $ '

# Amazon Q post block. Keep at the bottom of this file.
[[ -f "${HOME}/.local/share/amazon-q/shell/zshrc.post.zsh" ]] && builtin source "${HOME}/.local/share/amazon-q/shell/zshrc.post.zsh"
EOF

# install audit-report, the helper that the commands in scripts/README.md use
# to write each report as markdown, text and JSON files. Its only copy is the
# Setup block in scripts/README.md, so take it from there: from this checkout
# when run as a file, otherwise from GitHub (AUDIT_RESOURCES_REF picks the
# branch or tag; default main).
install_audit_report() {
    local here="" readme="" helper
    if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
        here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    fi
    if [[ -n "$here" && -f "$here/../scripts/README.md" ]]; then
        readme="$(cat "$here/../scripts/README.md")"
    else
        readme="$(curl -fsSL "https://raw.githubusercontent.com/fortunecookiezen/aws-audit-resources/${AUDIT_RESOURCES_REF:-main}/scripts/README.md")" || readme=""
    fi
    helper="$(printf '%s\n' "$readme" | awk 'index($0, "cat > \"$HOME/bin/audit-report\" <<") == 1 {f = 1; next} $0 == "AUDIT_REPORT" {f = 0} f')"
    if [[ "$helper" != "#!/usr/bin/env bash"* || "$helper" != *"audit-report NAME"* ]]; then
        echo "WARNING: couldn't read audit-report from scripts/README.md; paste its Setup block instead." >&2
        return 1
    fi
    printf '%s\n' "$helper" > ~/bin/audit-report
    chmod +x ~/bin/audit-report
    echo "Installed ~/bin/audit-report"
}
install_audit_report

# install terraform
sudo yum install -y yum-utils shadow-utils
sudo yum-config-manager --add-repo https://rpm.releases.hashicorp.com/AmazonLinux/hashicorp.repo
sudo yum -y install terraform
terraform -install-autocomplete

# install iam-collect and iam-lens
npm install -g @cloud-copilot/iam-collect --prefix .
npm install -g @cloud-copilot/iam-lens --prefix .

echo "done with setup.sh, paste the following into your shell to complete terminal setup:
 source .bashrc.d/bashrc
then see scripts/README.md in aws-audit-resources for the audit-report commands (its Setup block is already done)."
