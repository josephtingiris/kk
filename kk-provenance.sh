#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Joseph Tingiris
#
# kk-provenance - knock knock, who's there? provenance. provenance, who?
#
# orchestrate a kk+git+ots+blockchain workflow to securely manage proof of possession of a kk asset
#
# 20261230 - joseph@tingiris.net ... knowing is half the battle. proving it is the other half.
#
# basic clone/howto use:
#
# 0.  prequisites: create 3 different git repositories (e.g. origin, github, gitlab) and ensure ssh access to each
#
# 1a. clone a repo, ie:
#     mkdir jt && cd jt && git clone git@git.tingiris.net:josephtingiris/jt.git
#
# -OR-
#
# 1b. git init a 'normal' signing repo, ie:
#     mkdir jt && cd jt && git init -b main
#     (then run kk-provenance.sh . --init, which configures local SSH signing)
#
# 2. ensure KK_DIR; typically, add a .kk file (or export KK_DIR), ie:
#    echo '~/prj/provenance/jt.kk' > .kk && kk.sh --dir
#
# 3. initialize KK_DIR as a 'private provenance' repo, ie:
#    kk-provenance . --init # private
#
# 4. verify kk.sh works, ie:
#    kk.sh ls
#
# 5. add .kk files to the repo, eg:
#    kk.sh README.md
#
# 6. run kk-provenance, ie:
#    kk-provenance .
#
# 7. alternatively, seal an entire directory pwd, eg:
#    kk-provenance . --seal # includes .git (e.g. tar cvpf .)
#
# * repeat steps 5-7 as needed to add more .kk dirs and files
#

#
# guards
#

# return if this file was sourced
[ "${BASH_SOURCE[0]}" != "${0}" ] && printf "\naborting ... '${BASH_SOURCE[0]}' must be executed\n\n" && return 1

set -euo pipefail

#
# configuration
#

BITCOIND_RPC_HOST="${BITCOIND_RPC_HOST:-'localhost'}"
BITCOIND_RPC_CIDR="${BITCOIND_RPC_CIDR:-'192.168.1.0/24'}"
BITCOIND_RPC_PORT="${BITCOIND_RPC_PORT:-'8333'}"
BITCOIND_RPC_USER="${BITCOIND_RPC_USER:-'bitcoin'}"
BITCOIND_RPC_PASS="${BITCOIND_RPC_PASS:-'bitcoin'}"

VERBOSE="${VERBOSE:-0}" # 0=quiet, 1=verbose, 2=debug

# defaults this script owns, named the way kk.sh names its constants
readonly KK_PROVENANCE_SIGNERS_DEFAULT="${HOME}/.ssh/authorized_signing_keys" # gpg.ssh.allowedSignersFile; Joseph's machines already agree on it
readonly KK_PROVENANCE_SIGNING_KEY_DEFAULT="${HOME}/.ssh/id_ed25519.pub"

#
# functions
#

# configure SSH commit signing in the CURRENT repository - local config only.
kk_provenance_signing_configure() (
    set -euo pipefail
    local signers="${KK_PROVENANCE_ALLOWED_SIGNERS:-${KK_PROVENANCE_SIGNERS_DEFAULT}}"
    local key="${KK_PROVENANCE_SIGNING_KEY:-${KK_PROVENANCE_SIGNING_KEY_DEFAULT}}"

    [ -r "${signers}" ] || {
        echo "allowed signers file not readable: ${signers}" >&2
        return 1
    }
    [ -r "${key}" ] || {
        echo "signing key not readable: ${key}" >&2
        return 1
    }

    # the locked conventions:
    # * gpg.ssh.allowedSignersFile points at ~/.ssh/authorized_signing_keys
    # * log.showSignature true so a reader of `git log` sees whether a commit verifies
    # * scripts that parse shas must use rev-list or --no-show-signature

    git config --local gpg.format ssh
    git config --local commit.gpgsign true
    git config --local tag.gpgsign true
    git config --local user.signingkey "${key}"
    git config --local gpg.ssh.allowedSignersFile "${signers}"
    git config --local log.showSignature true

    # prove the configuration works on this repository before anything relies on it
    git config --local --get gpg.format
    git config --local --get gpg.ssh.allowedSignersFile
    git config --local --get log.showSignature
)

# init the provenance repo on main, with signing configured. No remote is added: the caller decides what remote a vault talks to.
kk_provenance_repo_init() (
    set -euo pipefail
    local dir="${1}"
    mkdir -p "${dir}"
    cd "${dir}"
    if [ ! -d .git ]; then
        git init -b main
    fi
    # local, not global: the identity is this repo's
    [ -n "${KK_PROVENANCE_GIT_USER_NAME:-}" ] && git config --local user.name "${KK_PROVENANCE_GIT_USER_NAME}"
    [ -n "${KK_PROVENANCE_GIT_USER_EMAIL:-}" ] && git config --local user.email "${KK_PROVENANCE_GIT_USER_EMAIL}"
    kk_provenance_signing_configure
)

# init the private vault layout: the .provenance/ dir, kept out of the outer commit by an ignore rule, and no non-origin remote on the vault.
kk_provenance_vault_init() (
    set -euo pipefail
    local dir="${1}" public_dir="${KK_PROVENANCE_PUBLIC_DIR:-.provenance}"
    cd "${dir}"

    mkdir -p "${public_dir}"

    # The public dir is a subdirectory here, so a bare name is enough and it does not collide with any ignore rule the outer tree owns.
    local ign="$(basename "${public_dir}")"
    touch .gitignore
    grep -qxF "${ign}" .gitignore || printf '%s\n' "${ign}" >> .gitignore
    LC_ALL=C sort -u .gitignore -o .gitignore
    git rm --cached --quiet -- "${public_dir}" 2> /dev/null || true

    # the vault carries origin only; non-origin remotes are the public mirror's business, not the vault's
    local r
    for r in $(git remote); do
        [ "${r}" = "origin" ] && continue
        git remote remove "${r}"
    done

    git add .gitignore
    git status --porcelain -- .gitignore | grep -q . && git commit -S -m "ignore ${ign}" || true
)

# ask the user a yes/no question, return 0 for yes, 1 for no
kk_provenance_ask_yn() {
    local ask_message="${1:-}"

    KK_PROVENANCE_ASKYN="${KK_PROVENANCE_ASKYN:-}"
    local askyn="${KK_PROVENANCE_ASKYN,,}"
    [[ "${askyn:-}" == '0' || "${askyn:-}" == 'false' || "${askyn:-}" == 'no' ]] && return 1
    [[ "${askyn:-}" == '1' || "${askyn:-}" == 'true' || "${askyn:-}" == 'yes' ]] && return 0

    unset -v askyn

    local askyn_yellow=$'\033[43m'
    local askyn_red=$'\033[41m'
    local askyn_magenta=$'\033[45m'
    local askyn_blue=$'\033[44m'
    local askyn_green=$'\033[42m'
    local reset=$'\033[0m'

    local askyn_color=''

    if [[ "${ask_message}" == *"WARNING:"* ]]; then
        askyn_color="${askyn_yellow}"
    elif [[ "${ask_message}" == *"ERROR:"* ]]; then
        askyn_color=${askyn_red}""
    elif [[ "${ask_message}" == *"INFO:"* ]]; then
        askyn_color="${askyn_magenta}"
    elif [[ "${ask_message}" == *"NOTICE:"* ]]; then
        askyn_color="${askyn_blue}"
    elif [[ "${ask_message}" == *"SUCCESS:"* ]]; then
        askyn_color="${askyn_green}"
    fi

    echo >&2
    [ "${askyn_color}" != '' ] && echo -n "${askyn_color}" >&2
    echo -n "${ask_message} (y/n/q)?" >&2
    [ "${askyn_color}" != '' ] && printf '%s' "${reset}" >&2
    echo -n ' ' >&2

    if [ -t 0 ]; then
        read -r askyn
    elif [ -e /dev/tty ]; then
        read -r askyn < /dev/tty
    else
        return 1 # fallback to 'no' if no tty exists
    fi

    askyn="${askyn,,}"
    if [ "${askyn:0:1}" == "q" ]; then
        echo >&2
        echo "aborting ... quit" >&2
        echo >&2
        exit 1
    fi
    if [ "${askyn:0:1}" == "y" ]; then
        return 0
    else
        return 1
    fi
}

kk_provenance_bitcoin_watch() {
    watch -n 30 "bitcoin-cli getblockchaininfo | jq '{blocks,headers,percent:(.verificationprogress*100),initialblockdownload}'"
    exit ${?}
}

kk_provenance_dependency_report() {
    local missing=()

    type -P git &> /dev/null || missing+=("git")
    type -P sha256sum &> /dev/null || missing+=("sha256sum")
    type -P ots &> /dev/null || missing+=("ots")
    type -P bitcoin-cli &> /dev/null || missing+=("bitcoin-cli")

    if [ ${#missing[@]} -eq 0 ]; then
        return 0
    fi

    echo "# missing: ${missing[*]}"
    echo

    if [ "${KK_PROVENANCE_INSTALL_DEPS:-0}" != '1' ]; then
        echo "# not installing; run with --install-deps to install, or install them yourself:"
        echo "#   ots          pip install --user opentimestamps-client"
        echo "#   bitcoin-cli  the bitcoin-core-utils package for your distribution"
        echo
        return 0
    fi

    if [[ " ${missing[*]} " == *" ots "* ]]; then
        echo "# installing ots ..."
        command pip install --user opentimestamps-client || aborting "pip install --user opentimestamps-client failed"
    fi

    if [[ " ${missing[*]} " == *" bitcoin-cli "* ]]; then
        echo "# bitcoin-cli is not installed by this script; install bitcoin-core-utils for your distribution"
    fi

    echo
}

kk_provenance_init() {
    # tools may be installed in ${HOME}/bin or ${HOME}/.local/bin; add to PATH
    export PATH="${PATH}:${HOME}/bin:${HOME}/.local/bin"

    # parse command line arguments
    kk_provenance_arguments_parse "${@}"

    # install dependencies if not already installed
    kk_provenance_dependency_report

    export KK_PROVENANCE_REMOTES="${KK_PROVENANCE_REMOTES:-"github gitlab"}"

    env | grep KK_PROVENANCE_ | sort
}

kk_provenance_main() {
    # guards

    type -P git &> /dev/null || aborting "git not found executable"

    if [ -z "${KK_PROVENANCE_KK_SH:-}" ]; then
        local _here
        _here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
        if [ -x "${_here}/kk.sh" ]; then
            KK_PROVENANCE_KK_SH="${_here}/kk.sh"
        elif type -P kk.sh &> /dev/null; then
            KK_PROVENANCE_KK_SH="$(type -P kk.sh)"
        else
            aborting "kk.sh not found: neither beside this script (${_here}) nor on PATH"
        fi
    fi
    export KK_PROVENANCE_KK_SH

    type -P sha256sum &> /dev/null || aborting "sha256sum not found executable"

    # ots is required only where a stamp is made or verified; bitcoin-cli only by --bitcoin-watch-blockchaininfo. Neither is needed to --init, --log, or to
    # copy an existing .ots. Gated rather than global so a machine without bitcoin can still initialize a vault.
    if [ "${KK_PROVENANCE_INIT_GIT_REPO:-0}" != '1' ] && [ "${KK_DIR_LOG:-0}" != '1' ]; then
        type -P ots &> /dev/null || aborting "ots not found executable (needed to stamp or verify; use --init or --log without it)"
    fi

    # bootstrap

    export KK_PROVENANCE_PUBLIC_DIR="${KK_PROVENANCE_PUBLIC_DIR:-.provenance}" # default to ./.provenance
    export KK_PROVENANCE_PWD="${PWD}"
    export KK_PROVENANCE_PWD_BASENAME="$(basename "${KK_PROVENANCE_PWD}")"

    export KK_PROVENANCE_GIT_REPO_NAME="${KK_PROVENANCE_GIT_REPO_NAME:-$(git config --get remote.origin.url | awk -F/ '{print $NF}' | sed 's/\.git$//')}"
    export KK_PROVENANCE_GIT_REPO_OWNER="${KK_PROVENANCE_GIT_REPO_OWNER:-$(git config --get remote.origin.url | awk -F: '{print $NF}' | awk -F/ '{print $(NF-1)}')}"

    # the repo name and owner are needed to NAME a vault and to build witness URLs.
    # --init on a local tree does not need them: the vault is whatever KK_DIR says.
    if [ "${KK_PROVENANCE_INIT_GIT_REPO:-0}" != '1' ]; then
        [ -z "${KK_PROVENANCE_GIT_REPO_NAME}" ] && aborting "KK_PROVENANCE_GIT_REPO_NAME not found; 'git config --get remote.origin.url' failed, could not determine the origin remote (set KK_PROVENANCE_GIT_REPO_NAME to override)"
        [ -z "${KK_PROVENANCE_GIT_REPO_OWNER}" ] && aborting "KK_PROVENANCE_GIT_REPO_OWNER not found; 'git config --get remote.origin.url' failed, could not determine the origin remote (set KK_PROVENANCE_GIT_REPO_OWNER to override)"
    fi

    unset -v KK_DIR # don't rely on external KK_DIR environment variable; use kk.sh --dir to determine the actual KK_DIR directory

    export KK_DIR="$("${KK_PROVENANCE_KK_SH}" --dir)"
    export KK_DIR="$(realpath "${KK_DIR}" 2> /dev/null || echo "${KK_DIR}")"

    [ ! -d "${KK_PROVENANCE_DIR}" ] && aborting "directory '${KK_PROVENANCE_DIR}' not found"
    [ ! -d "${KK_PROVENANCE_DIR}/.git" ] && aborting "directory '${KK_PROVENANCE_DIR}/.git' directory not found; a valid git repository is required for provenance"

    if [ "${KK_PROVENANCE_ASSET_MODE}" == 'private' ]; then
        [ "${KK_DIR}" == "${KK_PROVENANCE_DIR}" ] && aborting "KK_DIR='${KK_DIR}' and KK_PROVENANCE_DIR='${KK_PROVENANCE_DIR}' must be different directories"
    fi

    # PWD (parent)

    cd "${KK_PROVENANCE_DIR}" || aborting "cd '${KK_PROVENANCE_DIR}' failed"

    if [ ${KK_PROVENANCE_INIT_GIT_REPO:-0} -eq 1 ]; then
        # --init

        [ ${KK_DIR_LOG} -eq 1 ] && aborting "cannot --log during --init"
        [ ${KK_DIR_RESYNC} -eq 1 ] && aborting "cannot --resync during --init"
        [ ${KK_PROVENANCE_DIR_SEAL} -eq 1 ] && aborting "cannot --seal during --init"

        echo
        echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) provenance init"
        echo

        echo "# ${KK_DIR} - init the provenance repo (main, signing local to it)"
        echo
        kk_provenance_repo_init "${KK_DIR}" || aborting "init of the provenance repo at '${KK_DIR}' failed"

        if [ "${KK_PROVENANCE_ASSET_MODE}" == 'private' ]; then
            echo "# ${KK_DIR} - init the vault layout (${KK_PROVENANCE_PUBLIC_DIR}/ ignored, origin only)"
            echo
            kk_provenance_vault_init "${KK_DIR}" || aborting "init of the vault layout at '${KK_DIR}' failed"
        fi

        cd "${KK_PROVENANCE_PWD}" || aborting "cd '${KK_PROVENANCE_PWD}' failed"

        exit 0
    fi

    [ ! -d "${KK_DIR}" ] && aborting "KK_DIR='${KK_DIR}' directory not found; setup & use kk, first"

    echo
    echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) provenance"
    echo

    echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) kk.sh ls"
    if ! kk_ls_out="$("${KK_PROVENANCE_KK_SH}" ls --json 2>&1)"; then
        [ -n "${kk_ls_out}" ] && echo "${kk_ls_out}"
        aborting "kk.sh ls failed for ${KK_DIR}"
    fi
    if [ "$(printf '%s' "${kk_ls_out}" | tr -d '[:space:]')" = '[]' ]; then
        echo "# ${KK_DIR} - no assets yet (first seal)"
    fi

    # --seal
    if [ ${KK_PROVENANCE_DIR_SEAL} -eq 1 ]; then
        echo
        echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) seal"

        if kk_provenance_ask_yn "NOTICE: seal new provenance for '${KK_PROVENANCE_DIR}'"; then
            echo
            "${KK_PROVENANCE_KK_SH}" ${KK_PROVENANCE_DIR} --force
        fi
    fi

    # KK_DIR

    cd "${KK_DIR}" || aborting "cd '${KK_DIR}' failed"

    if [ ! -d "${KK_DIR}/.git" ]; then
        aborting "'${KK_DIR}/.git' directory not found (try kk-provenance.sh ${KK_PROVENANCE_PWD} --init)"
    fi

    # --log
    if [ ${KK_DIR_LOG} -eq 1 ]; then
        if [ "${KK_PROVENANCE_ASSET_MODE}" == 'private' ]; then
            cd "${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}" || aborting "cd '${KK_DIR}' failed"
        else
            cd "${KK_DIR}" || aborting "cd '${KK_DIR}' failed"
        fi

        local git_log_rc=0
        echo
        echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) git --no-pager log"
        echo
        git --no-pager log
        git_log_rc=${?}
        echo

        return ${git_log_rc}
    fi

    # --resync
    if [ ${KK_DIR_RESYNC} -eq 1 ]; then
        echo
        echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) resync"
        echo

        local resync_dir resync_pwd="${PWD}" resync_remote
        for resync_dir in . "${KK_PROVENANCE_PUBLIC_DIR}"; do
            if [ -d "${resync_dir}" ]; then
                cd "${resync_dir}" || aborting "cd '${resync_dir}' failed"

                echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) git remote -v"
                echo
                git remote -v
                echo

                while read -r resync_remote; do
                    echo "# [${PWD}] (${resync_remote}) git pull ${resync_remote} main"
                    echo
                    git pull ${resync_remote} main 2>&1 || aborting "git pull ${resync_remote} failed"
                    echo

                    echo "# [${PWD}] (${resync_remote}) git push ${resync_remote} main"
                    echo
                    git push "${resync_remote}" main 2>&1 || aborting "git push ${resync_remote} failed"
                    echo
                done < <(git remote -v | grep push | awk '{print $1}' | sort)
                unset -v resync_remote

                echo "# [${PWD}] (${resync_remote}) git status"
                echo
                git status || aborting "git status failed"
                echo
            fi
        done
        unset -v resync_dir resync_remote

        cd "${resync_pwd}" || aborting "cd '${resync_pwd}' failed"

        return
    fi

    #
    # verifications
    #

    if [ ! -d "${KK_DIR}/.git" ]; then
        # double check if .git directory was created
        aborting "'${KK_DIR}/.git' directory not found (try kk-provenance.sh ${KK_PROVENANCE_PWD} --init)"
    fi

    if [ "${KK_PROVENANCE_ASSET_MODE}" == 'private' ]; then
        # provenance remotes should not exist in KK_DIR if provenance is private
        local provenance_public=0 # false

        local provenance_remote provenance_remotes="${KK_PROVENANCE_REMOTES}"
        for provenance_remote in ${provenance_remotes}; do
            if git remote get-url "${provenance_remote}" &> /dev/null; then
                provenance_public=1
                break
            fi
        done

        if [ ${provenance_public} -eq 1 ]; then
            git remote -v
            aborting "asset mode is private but public remotes found in KK_DIR (try kk-provenance.sh ${KK_PROVENANCE_PWD} --assets public)"
        fi

        if [ ! -d "${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}" ]; then
            # double check if provenance directory was created
            aborting "'${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}' directory not found (try kk-provenance.sh ${KK_PROVENANCE_PWD} --init --assets private)"
        fi
    fi

    if [ "${KK_PROVENANCE_ASSET_MODE}" == 'public' ]; then
        if [ -d "${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}" ]; then
            # double check if provenance directory was created
            aborting "'${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}' directory found (try removing it first)"
        fi
    fi

    echo
    echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) git remote -v"
    echo
    git remote -v 2>&1 || aborting "git remote -v failed"
    echo

    #
    # asset artifacts
    #

    echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) verify *.kk asset artifacts"
    echo

    local kk_file
    for kk_file in *.kk; do
        [ ! -f "${kk_file}" ] && continue
        echo "+ ${PWD}/${kk_file}"

        # evalute .sha256 file to ensure the .kk file is valid, otherwise create a new .sha256 file for the .kk file
        if [ -f "${kk_file}.sha256" ]; then
            sha256sum -c "${PWD}/${kk_file}.sha256" &> /dev/null || aborting "sha256sum -c ${PWD}/${kk_file}.sha256 failed"
            echo "+ ${PWD}/${kk_file}.sha256 - OK"
        else
            echo "+ ${PWD}/${kk_file}.sha256 - creating"
            sha256sum "${kk_file}" > "${PWD}/${kk_file}.sha256" || aborting "sha256sum -c ${PWD}/${kk_file}.sha256 failed"
        fi

        # evalute .ots file to ensure the .kk file is timestamped
        if [ -f "${kk_file}.ots" ]; then
            local verify_as_of verify_block verify_raw verify_rc=0
            verify_raw="$(ots --no-cache verify "${kk_file}.ots" -f "${kk_file}" 2>&1)" || verify_rc=${?}
            verify_raw="$(printf '%s\n' "${verify_raw}" | grep -E '^Success(.*)as of ' || true)"

            verify_as_of="$(echo "${verify_raw}" | awk -F'as of ' '{print $NF}')"
            verify_block="$(echo "${verify_raw}" | awk -F'block ' '{print $NF}' | awk '{print $1}')"
            # if verify block is not a number, then set verify_block to empty string
            if ! [[ "${verify_block}" =~ ^[0-9]+$ ]]; then
                verify_as_of=''
                verify_block=''
            fi

            if [ ${verify_rc} -eq 0 ] && [ "${verify_as_of}" != '' ] && [ "${verify_block}" != '' ]; then
                # NOTE: ots uprade will create a .bak file of the pending .ots; unverified .ots files are smaller (~840 bytes)
                ots upgrade "${kk_file}.ots" &> /dev/null || aborting "ots upgrade ${kk_file}.ots failed (does its .bak file exist?)"
                ots --no-cache verify "${kk_file}.ots" -f "${kk_file}" &> /dev/null || aborting "ots verify ${kk_file}.ots -f ${kk_file} failed (encore)"
                echo "+ ${PWD}/${kk_file}.ots - verify - [${verify_block}] (${verify_as_of}) - OK"
            else
                if [ ${KK_PROVENANCE_WAIT} -eq 1 ]; then
                    echo "+ ${PWD}/${kk_file}.ots - verify - [rc=${verify_rc}] (wait)"
                    echo
                    ots --no-cache --wait verify "${kk_file}.ots" -f "${kk_file}" 2>&1
                else
                    echo "+ ${PWD}/${kk_file}.ots - verify - [rc=${verify_rc}] (try again later)"
                    echo
                    # a PENDING stamp is the normal state right after stamping: the calendars have it, Bitcoin has not confirmed it yet. That is
                    # not a failure, so the verify output is shown and the script carries on. `|| true` keeps `set -e` from treating it as one.
                    ots --no-cache verify "${kk_file}.ots" -f "${kk_file}" 2>&1 || true
                fi

                #bitcoin-cli getblockchaininfo | jq '{blocks,headers,percent:(.verificationprogress*100),initialblockdownload}'
                #ots --no-cache info "${kk_file}.ots"
            fi
        else
            echo "+ ${PWD}/${kk_file}.ots - stamp"
            echo
            if [ ${KK_PROVENANCE_WAIT} -eq 1 ]; then
                ots --wait stamp "${kk_file}" || aborting "ots stamp ${kk_file} failed"
            else
                ots stamp "${kk_file}" || aborting "ots stamp ${kk_file} failed"
            fi
            echo
        fi

        [ -r "${PWD}/${kk_file}.sha256" ] || aborting "${PWD}/${kk_file}.sha256 file not found not readable"
        [ -r "${PWD}/${kk_file}.ots" ] || aborting "${PWD}/${kk_file}.ots file not found not readable"

        if [ "${KK_PROVENANCE_ASSET_MODE}" == 'private' ]; then
            if [ ! -d "${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}" ]; then
                aborting "'${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}' directory not found (try kk-provenance.sh ${KK_PROVENANCE_PWD} --init --assets private)"
            fi

            if [ ! -f "${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.sha256" ] && [ -r "${KK_DIR}/${kk_file}.sha256" ]; then
                echo "+ ${PWD}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.sha256 - copying"
                cp "${kk_file}.sha256" "${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.sha256" || aborting "cp ${kk_file}.sha256 ${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.sha256 failed"
            fi

            if [ ! -f "${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.ots" ] && [ -r "${KK_DIR}/${kk_file}.ots" ]; then
                echo "+ ${PWD}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.ots - copying"
                cp "${kk_file}.ots" "${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.ots" || aborting "cp ${kk_file}.ots ${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.ots failed"
            fi

            if [ ! -f "${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.ots.bak" ] && [ -r "${KK_DIR}/${kk_file}.ots.bak" ]; then
                echo "+ ${PWD}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.ots.bak - copying"
                cp "${kk_file}.ots.bak" "${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.ots.bak" || aborting "cp ${kk_file}.ots.bak ${KK_DIR}/${KK_PROVENANCE_PUBLIC_DIR}/${kk_file}.ots.bak failed"
            fi
        fi

        echo
    done
    unset -v kk_file

    local git_commit_dir git_commit_dirs

    git_commit_dirs=()

    if [ "${KK_PROVENANCE_ASSET_MODE}" == 'private' ]; then
        git_commit_dirs+=("${PWD}/${KK_PROVENANCE_PUBLIC_DIR}")
    fi

    git_commit_dirs+=("${PWD}")

    for git_commit_dir in "${git_commit_dirs[@]}"; do

        echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) cd ${git_commit_dir}"
        echo

        cd "${git_commit_dir}" || aborting "cd '${git_commit_dir}' failed"

        if git status --porcelain | grep -q .; then
            # there are outstanding changes to commit
            echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) git status"
            echo
            git status
            echo

            local repo_root
            repo_root="$(git rev-parse --show-toplevel)"
            while IFS= read -r status_line; do
                local status_file
                status_file="$(printf '%s' "${status_line}" | sed 's/^...//')"
                [ -n "${status_file}" ] || continue
                # a rename is reported as "old -> new"; take the new side
                status_file="${status_file##* -> }"
                echo "+ ADD - ${repo_root}/${status_file}"
                git -C "${repo_root}" add -- "${status_file}" || aborting "git add ${status_file} failed"
            done < <(git -C "${repo_root}" status --porcelain)
            unset -v status_line repo_root

            local git_commit_sha256="$(git status --porcelain | grep -Ev '^\?\? ' | grep --color=never . | sha256sum | awk '{print $1}')" git_commit_sha256_check
            # echo -n | sha256sum # e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  -
            # echo | sha256sum # 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b  -
            if [ "${git_commit_sha256}" != '' ] && [ "${git_commit_sha256}" != 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' ] && [ "${git_commit_sha256}" != '01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b' ]; then
                # there are files to commit

                echo
                echo "# [${PWD}] (${KK_PROVENANCE_ASSET_MODE}) git commit -m '${git_commit_sha256}'"
                echo

                git_commit_sha256_check="$(git status --porcelain | grep -Ev '^\?\? ' | grep --color=never . | sha256sum | awk '{print $1}')"
                if [ "${git_commit_sha256}" == "${git_commit_sha256_check}" ]; then
                    git commit -m "${git_commit_sha256}" &> /dev/null || aborting "git commit -m '${git_commit_sha256}' failed"
                else
                    aborting "git commit -m '${git_commit_sha256}' failed; git status changed"
                fi
            else
                aborting "git commit -m '${git_commit_sha256}' failed; no files to commit"
            fi
        else
            echo "# ${KK_DIR} - git status - OK (no changes to commit)"
        fi

        local commit_remote

        while read -r commit_remote; do
            echo "# [${PWD}] (${commit_remote}) git pull ${commit_remote} main"
            echo
            if git -C "$(git rev-parse --show-toplevel)" ls-remote --exit-code --heads "${commit_remote}" main &> /dev/null; then
                git -C "$(git rev-parse --show-toplevel)" pull "${commit_remote}" main 2>&1 || aborting "git pull ${commit_remote} failed"
            else
                echo "# ${commit_remote} has no main yet (first push); nothing to pull"
            fi
            echo

            echo "# [${PWD}] (${commit_remote}) git push ${commit_remote} main"
            echo
            git push "${commit_remote}" main 2>&1 || aborting "git push ${commit_remote} failed"
            echo

            echo "# [${PWD}] (${commit_remote}) git ls-tree -r ${commit_remote}/main"
            echo
            git ls-tree -r ${commit_remote}/main | sort -k 4,4
            echo
        done < <(git remote -v | grep push | awk '{print $1}' | sort)
        unset -v commit_remote
    done
    unset -v git_commit_dir git_commit_dirs

    unset -v kk_file

    # return to original directory
    cd "${KK_PROVENANCE_PWD}" || aborting "cd '${KK_PROVENANCE_PWD}' failed"
}

kk_provenance_arguments_parse() {
    export KK_PROVENANCE_DIR="${KK_PROVENANCE_DIR:-}"
    export KK_PROVENANCE_ASSET_MODE="${KK_PROVENANCE_ASSET_MODE:-}"

    # initialize flags to 0 (false)
    export KK_PROVENANCE_DIR_SEAL=0
    export KK_PROVENANCE_INIT_GIT_REPO=0
    export KK_PROVENANCE_WAIT=0
    export KK_DIR_LOG=0
    export KK_DIR_RESYNC=0

    local i=1
    while [[ ${i} -le ${#} ]]; do
        case "${!i}" in
            -a | --assets)
                i=$((i + 1))
                export KK_PROVENANCE_ASSET_MODE="${!i}"
                i=$((i + 1))
                ;;
            -bi | --bitcoin-watch-blockchaininfo)
                kk_provenance_bitcoin_watch
                exit ${?}
                ;;
            -h | --help)
                usage
                ;;
            -i | --init)
                KK_PROVENANCE_INIT_GIT_REPO=1
                i=$((i + 1))
                ;;
            -l | --log)
                KK_DIR_LOG=1
                i=$((i + 1))
                ;;
            -n | --no)
                export KK_PROVENANCE_ASKYN=0
                i=$((i + 1))
                ;;
            -r | --resync)
                KK_DIR_RESYNC=1
                i=$((i + 1))
                ;;
            -s | --seal)
                KK_PROVENANCE_DIR_SEAL=1
                i=$((i + 1))
                ;;
            -v | --version)
                echo "kk-provenance 0.1.0"
                exit 0
                ;;
            -w | --wait)
                KK_PROVENANCE_WAIT=1
                i=$((i + 1))
                ;;
            -y | --yes)
                export KK_PROVENANCE_ASKYN=1
                i=$((i + 1))
                ;;
            -*)
                usage "unknown option: ${!i}"
                ;;
            *)
                # the first non-flag argument is the directory
                if [ -z "${KK_PROVENANCE_DIR:-}" ]; then
                    export KK_PROVENANCE_DIR="$(realpath "${!i}")"
                else
                    usage "invalid arguments; too many positional arguments"
                fi
                i=$((i + 1))
                ;;
        esac
    done

    if [ "${KK_PROVENANCE_ASSET_MODE}" != 'private' ] && [ "${KK_PROVENANCE_ASSET_MODE}" != 'public' ]; then
        if [ "${KK_PROVENANCE_ASSET_MODE}" == '' ]; then
            KK_PROVENANCE_ASSET_MODE='private'
        else
            usage "error: --assets <private|public> is required, not '${KK_PROVENANCE_ASSET_MODE}'"
        fi
    fi

    if [ -z "${KK_PROVENANCE_DIR:-}" ]; then
        usage "error: <directory> is required"
    fi
}

aborting() {
    echo
    echo "aborting ... ${@}"
    echo
    exit 1
}

usage() {
    cat << EOF
kk-provenance - knock knock, who's there? provenance. provenance, who?

usage: ${0} <directory> [flags]

flags:

    -h, --help                              show this message
    -v, --version                           show version

    -a, --assets <private|public>           *.kk asset files publish mode (default: private)
                                            <private> : restrict .kk assets to origin; push only public/*.{ots,sha256}* to non-origins
                                            <public>  : push all assets and build artifacts to all origins

    -bi, --bitcoin-watch-blockchaininfo     watch blockchain blocks, headers, percent, and initialblockdownload (IBD) status

    -i, --init                              git init provenance
    -l, --log                               git log provenance
    -r, --resync                            git pull/push provenance

    -s, --seal                              seal new provenance for <directory>

    -w, --wait                              wait for bitcoin blockchain confirmation
    -y, --yes                               automatically answer 'yes' to prompts
    -n, --no                                automatically answer 'no' to prompts
EOF
    if [ -n "${1:-}" ]; then
        echo
        echo "${1:-}"
    fi
    exit 2
}

#
# init
#

kk_provenance_init "${@}"

#
# main
#

kk_provenance_main

exit ${?}
