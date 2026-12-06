# Using Cloudshell as your audit tool

## execute [setup.sh](./setup.sh) and be done with it

`setup.sh` sets up the bash and zsh prompts, installs `audit-report` (the
helper that the copy-and-paste commands in
[`../scripts/README.md`](../scripts/README.md) use to write markdown, text
and JSON report files), Terraform, and iam-collect/iam-lens. CloudShell
keeps your home directory between sessions, so run it once; `~/bin/audit-report`
stays installed and on your `PATH` in later sessions.

It's safe to run again, for example to pick up a newer `audit-report` or
shell settings. It rewrites `~/.bashrc.d/bashrc` and `~/.zshrc` whole rather
than adding to them. If either has changed since it last wrote them (your own
edits, or a file from before you ran it), it first copies the old one to
`~/.cloudshell-setup-backups/` as `bashrc.<UTC timestamp>` or
`zshrc.<UTC timestamp>`, so nothing you had is lost; copy anything you want to
keep back in. It skips Terraform if it's already installed (upgrade with
`sudo yum -y update terraform`) and updates iam-collect and iam-lens in place.

```bash
curl -fsSL https://raw.githubusercontent.com/fortunecookiezen/aws-audit-resources/refs/heads/main/cloudshell/setup.sh | bash -
```

## Individual Steps for those with commitment issues

### .bashrc.d/bashrc

This replaces `~/.bashrc.d/bashrc`, after copying any existing one to
`~/.cloudshell-setup-backups/`.

```bash
mkdir -p ~/bin ~/.bashrc.d ~/.cloudshell-setup-backups
[[ -f ~/.bashrc.d/bashrc ]] && cp -p ~/.bashrc.d/bashrc ~/.cloudshell-setup-backups/bashrc.$(date -u +%Y%m%dT%H%M%SZ)

cat <<'EOF' > ~/.bashrc.d/bashrc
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

# terraform tab completion
if command -v terraform >/dev/null 2>&1; then
    complete -C "$(command -v terraform)" terraform
fi
EOF

for file in ~/.bashrc.d/*; do
    if [[ -f $file ]]; then
        echo "Sourcing $file"
        . "$file"
    fi
done
```

### create .zshrc

This replaces `~/.zshrc`, after copying any existing one to
`~/.cloudshell-setup-backups/`.

```bash
mkdir -p ~/.cloudshell-setup-backups
[[ -f ~/.zshrc ]] && cp -p ~/.zshrc ~/.cloudshell-setup-backups/zshrc.$(date -u +%Y%m%dT%H%M%SZ)
cat <<'EOF' > ~/.zshrc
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
if (( $+commands[terraform] )); then
    complete -o nospace -C "$commands[terraform]" terraform
fi

# who uses nano? what kind of children are we raising?
export EDITOR=`which vi`

# actual prompt
PROMPT='[%n@%m] %c %F{green}$(parse_git_branch)%f %F{214}$(get_region)%f $ '

# Amazon Q post block. Keep at the bottom of this file.
[[ -f "${HOME}/.local/share/amazon-q/shell/zshrc.post.zsh" ]] && builtin source "${HOME}/.local/share/amazon-q/shell/zshrc.post.zsh"
EOF
```

### install audit-report

`audit-report` is the helper that every command in
[`../scripts/README.md`](../scripts/README.md) pipes its result into, to
write the same report as markdown, text and JSON files under
`~/audit-reports/`. To install it by hand, paste that README's
[Setup block](../scripts/README.md#setup-paste-once-per-session). It
installs `~/bin/audit-report`, which persists between CloudShell sessions.
`setup.sh` installs the same helper by reading it from that block, so
there's only one copy to keep up to date. To have `setup.sh` take the helper
from a release tag instead of `main`, set `AUDIT_RESOURCES_REF`:

```bash
curl -fsSL https://raw.githubusercontent.com/fortunecookiezen/aws-audit-resources/refs/heads/main/cloudshell/setup.sh | AUDIT_RESOURCES_REF=v0.5.11 bash -
```

### install terraform

Terraform's tab completion is set up by the `.bashrc.d/bashrc` and `.zshrc`
steps above, so `terraform -install-autocomplete` isn't needed.

```bash
sudo yum install -y yum-utils shadow-utils
sudo yum-config-manager --add-repo https://rpm.releases.hashicorp.com/AmazonLinux/hashicorp.repo
sudo yum -y install terraform
```

### install iam-collect and iam-lens

Installs (or updates) both into `~/bin`, whatever the current directory.

```bash
npm install -g @cloud-copilot/iam-collect @cloud-copilot/iam-lens --prefix "$HOME"
```
