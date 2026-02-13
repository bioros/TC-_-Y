#!/bin/bash
# TC|_|Y v1.0.0 — VPN Nodes Auditor
# Полная поддержка Remnawave (зашифрованные подписки), Happ, Orion, Throne
# Парсит: Clash/Mihomo YAML, json://throne, sing-box JSON, vless/vmess/trojan/ss URL, base64

G='\033[0;32m'; R='\033[0;31m'; B='\033[0;34m'; Y='\033[1;33m'; C='\033[0;36m'; NC='\033[0m'
W='\033[1;37m'; DIM='\033[2m'; M='\033[0;35m'

echo -e "${B}╔════════════════════════════════════════════╗${NC}"
echo -e "${B}║     TC|_|Y — VPN Nodes Auditor v1.0        ║${NC}"
echo -e "${B}║                                            ║${NC}"
echo -e "${B}╚════════════════════════════════════════════╝${NC}\n"

read -p "Укажите ссылку подписки или домен: " INPUT
[[ -z "$INPUT" ]] && { echo -e "${R}Ошибка: Пустой ввод${NC}"; exit 1; }
command -v curl &>/dev/null || { echo -e "${R}Требуется curl${NC}"; exit 1; }
HAS_JQ=0; command -v jq &>/dev/null && HAS_JQ=1

# ═══════════════════════════════════════
# УТИЛИТЫ
# ═══════════════════════════════════════

is_dns_ip() {
    local ip="$1"
    case "$ip" in
        1.1.1.1|1.0.0.1|8.8.8.8|8.8.4.4|9.9.9.9|9.9.9.10) return 0 ;;
        208.67.222.222|208.67.220.220|77.88.8.8|77.88.8.1|77.88.8.88) return 0 ;;
        149.112.112.112|94.140.14.14|94.140.15.15) return 0 ;;
        *) return 1 ;;
    esac
}

classify_domain() {
    local d="$1"
    if [[ "$d" =~ ^(suipanel|panel|admin|dash|dashboard|manage) ]]; then
        echo "panel"; return
    fi
    if [[ "$d" =~ ^(semail|mail|smtp|imap|email|subscribe) ]]; then
        echo "subscription"; return
    fi
    if [[ "$d" =~ ^(cdn|static|assets|media|img|download) ]]; then
        echo "cdn"; return
    fi
    if [[ "$d" =~ (bypass|node|proxy|vpn|relay|server|gw|gateway|edge|exit|tunnel) ]]; then
        echo "vpn-node"; return
    fi
    if [[ "$d" =~ ^[a-z]{2}cdn[0-9] ]]; then
        echo "cdn-node"; return
    fi
    if [[ "$d" =~ ^[^.]+\.[^.]+$ ]]; then
        echo "root"; return
    fi
    echo "unknown"
}

resolve_doh() {
    local domain="$1"
    [[ -z "$domain" ]] && return 1
    [[ "$domain" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && { echo "$domain"; return 0; }

    local ip=""
    # Google DoH
    ip=$(curl -s --connect-timeout 5 "https://dns.google/resolve?name=${domain}&type=A" 2>/dev/null | \
        grep -oE '"data":"[^"]+"' | head -1 | cut -d'"' -f4)
    if [[ -n "$ip" && "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        if ! is_dns_ip "$ip"; then
            echo "$ip"; return 0
        fi
    fi

    # Cloudflare DoH
    ip=$(curl -s --connect-timeout 5 -H "accept: application/dns-json" \
        "https://cloudflare-dns.com/dns-query?name=${domain}&type=A" 2>/dev/null | \
        grep -oE '"data":"[^"]+"' | head -1 | cut -d'"' -f4)
    if [[ -n "$ip" && "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        if ! is_dns_ip "$ip"; then
            echo "$ip"; return 0
        fi
    fi

    # Системный DNS
    if command -v host &>/dev/null; then
        ip=$(host -t A "$domain" 2>/dev/null | grep -oE "([0-9]{1,3}\.){3}[0-9]{1,3}" | head -1)
        if [[ -n "$ip" ]] && ! is_dns_ip "$ip"; then
            echo "$ip"; return 0
        fi
    fi
    if command -v getent &>/dev/null; then
        ip=$(getent ahosts "$domain" 2>/dev/null | awk '{print $1}' | grep -E '^[0-9]+\.' | head -1)
        if [[ -n "$ip" ]] && ! is_dns_ip "$ip"; then
            echo "$ip"; return 0
        fi
    fi

    return 1
}

safe_b64_decode() {
    local input="$1"
    input=$(echo "$input" | tr -d '\r\n ')
    [[ ${#input} -lt 4 ]] && return 1

    local decoded
    decoded=$(echo "$input" | base64 -d 2>/dev/null)
    [[ $? -eq 0 && -n "$decoded" && ${#decoded} -gt 10 ]] && { echo "$decoded"; return 0; }

    local std=$(echo "$input" | tr '_-' '/+')
    while (( ${#std} % 4 != 0 )); do std+="="; done
    decoded=$(echo "$std" | base64 -d 2>/dev/null)
    [[ $? -eq 0 && -n "$decoded" && ${#decoded} -gt 10 ]] && { echo "$decoded"; return 0; }

    local padded="$input"
    while (( ${#padded} % 4 != 0 )); do padded+="="; done
    decoded=$(echo "$padded" | base64 -d 2>/dev/null)
    [[ $? -eq 0 && -n "$decoded" && ${#decoded} -gt 10 ]] && { echo "$decoded"; return 0; }

    return 1
}

# ═══════════════════════════════════════
# ПАРСЕРЫ
# ═══════════════════════════════════════

extract_hosts_json() {
    local json="$1"
    if [[ $HAS_JQ -eq 1 ]]; then
        echo "$json" | jq -r '
            [.. | objects | (
                .server // empty,
                .server_name // empty,
                .address // empty,
                .serverName // empty,
                .add // empty,
                .host // empty,
                .sni // empty,
                .hostname // empty,
                .remote_addr // empty,
                .peer // empty
            )] | .[] | select(. != null and . != "" and . != "0.0.0.0" and . != "127.0.0.1" and . != "localhost" and . != "dns")
        ' 2>/dev/null | sort -u
    else
        echo "$json" | grep -oE '"(server|server_name|address|serverName|add|host|sni|hostname)"[[:space:]]*:[[:space:]]*"[^"]+' | \
            cut -d'"' -f4 | grep -vE '^(0\.0\.0\.0|127\.|localhost|null|dns|)$' | sort -u
    fi
}

parse_clash_yaml() {
    local data="$1"
    local nodes=""

    local servers=$(echo "$data" | grep -E '^\s+server:\s' | awk '{print $2}' | tr -d '\r' | \
        grep -vE '^(0\.0\.0\.0|127\.|localhost|null)$')
    [[ -n "$servers" ]] && nodes+="$servers"$'\n'

    local snis=$(echo "$data" | grep -E '^\s+(servername|sni):\s' | awk '{print $2}' | tr -d '\r' | \
        grep -vE '^(0\.0\.0\.0|127\.|localhost|null)$')
    [[ -n "$snis" ]] && nodes+="$snis"$'\n'

    local hosts=$(echo "$data" | grep -E '^\s+host:\s' | awk '{print $2}' | tr -d '\r' | \
        grep -vE '^(0\.0\.0\.0|127\.|localhost|null|true|false)$')
    [[ -n "$hosts" ]] && nodes+="$hosts"$'\n'

    echo "$nodes"
}

parse_json_throne() {
    local data="$1"
    local nodes="" count=0

    while IFS= read -r line; do
        local remaining="$line"
        while [[ "$remaining" =~ json://throne#([A-Za-z0-9+/=_-]+) ]]; do
            local b64="${BASH_REMATCH[1]}"
            local decoded=$(safe_b64_decode "$b64")
            if [[ -n "$decoded" ]]; then
                ((count++))
                local hosts=$(extract_hosts_json "$decoded")
                [[ -n "$hosts" ]] && nodes+="$hosts"$'\n'
            fi
            remaining="${remaining#*${BASH_REMATCH[0]}}"
            [[ -z "$remaining" ]] && break
        done
    done <<< "$data"

    [[ $count -gt 0 ]] && echo -e "${C}==> Найдено json://throne конфигов: $count${NC}" >&2
    echo "$nodes"
}

parse_protocol_urls() {
    local data="$1"
    local nodes="" url_count=0

    while IFS= read -r line; do
        line=$(echo "$line" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        [[ -z "$line" ]] && continue

        if [[ "$line" =~ ^(vless|trojan|ss|ssr|hysteria2?|tuic|shadowsocks)://([^@]*@)?([^:/?#\[]+|\[[^\]]+\])(:[0-9]+)?(\?[^#]*)?(#.*)? ]]; then
            ((url_count++))
            local host="${BASH_REMATCH[3]}"
            local params="${BASH_REMATCH[5]}"
            host=$(echo "$host" | sed 's/.*@//; s/^\[//; s/\]$//')

            [[ -n "$host" && "$host" != "0.0.0.0" && "$host" != "127.0.0.1" ]] && nodes+="$host"$'\n'

            if [[ -n "$params" ]]; then
                for key in sni host serverName; do
                    local val=$(echo "$params" | grep -oP "(?<=${key}=)[^&]+" | head -1)
                    [[ -n "$val" && "$val" != "$host" && "$val" != "0.0.0.0" ]] && nodes+="$val"$'\n'
                done
            fi
        elif [[ "$line" =~ ^vmess://([A-Za-z0-9+/=_-]+)$ ]]; then
            ((url_count++))
            local decoded=$(safe_b64_decode "${BASH_REMATCH[1]}")
            if [[ -n "$decoded" ]]; then
                for key in add host server sni address; do
                    local val=$(echo "$decoded" | grep -oP "\"$key\"[[:space:]]*:[[:space:]]*\"[^\"]+\"" | grep -oP '"[^"]*"$' | tr -d '"')
                    [[ -n "$val" && "$val" != "0.0.0.0" && "$val" != "127.0.0.1" ]] && nodes+="$val"$'\n'
                done
            fi
        fi
    done <<< "$data"

    [[ $url_count -gt 0 ]] && echo -e "${C}==> Найдено URL конфигов: $url_count${NC}" >&2
    echo "$nodes"
}

parse_nodes() {
    local data="$1"
    local nodes=""

    # json://throne
    if echo "$data" | grep -q "json://throne#"; then
        echo -e "${C}==> Формат: json://throne (sing-box/Throne)${NC}" >&2
        nodes=$(parse_json_throne "$data")
        echo "$nodes"; return 0
    fi

    # Clash/Mihomo YAML
    if echo "$data" | head -5 | grep -qE '^(mixed-port|port|socks-port|proxies|proxy-groups):'; then
        echo -e "${C}==> Формат: Clash/Mihomo YAML${NC}" >&2
        nodes=$(parse_clash_yaml "$data")
        echo "$nodes"; return 0
    fi

    # JSON
    if [[ $HAS_JQ -eq 1 ]] && echo "$data" | jq -e . >/dev/null 2>&1; then
        echo -e "${C}==> Формат: JSON (Xray/V2Ray/sing-box)${NC}" >&2
        nodes=$(extract_hosts_json "$data")
        echo "$nodes"; return 0
    elif echo "$data" | grep -qE '^\s*[\[{]' && echo "$data" | grep -qE '"server"'; then
        echo -e "${C}==> Формат: JSON-подобный (без jq)${NC}" >&2
        nodes=$(extract_hosts_json "$data")
        echo "$nodes"; return 0
    fi

    # Протокольные URL
    if echo "$data" | grep -qE '(vless|vmess|trojan|ss|ssr|hysteria2?|tuic|shadowsocks)://'; then
        echo -e "${C}==> Формат: Протокольные URL (vless/vmess/trojan/...)${NC}" >&2
        nodes=$(parse_protocol_urls "$data")
        echo "$nodes"; return 0
    fi

    # Fallback
    echo -e "${C}==> Формат: неопределён, fallback grep${NC}" >&2
    nodes+=$(echo "$data" | grep -oE '"(add|host|server|sni|address|hostname|serverName|server_name)"[[:space:]]*:[[:space:]]*"[^"]*"' | \
        grep -oE '"[^"]+"$' | tr -d '"' | grep -vE '^(0\.0\.0\.0|127\.|null|localhost|dns|)$')
    nodes+=$'\n'
    nodes+=$(echo "$data" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | \
        grep -vE '^(0\.0\.0\.0|127\.|192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|255\.)' | sort -u)
    echo "$nodes"
}

check_encrypted() {
    local data="$1"
    local zero_count=0 total_count=0

    while IFS= read -r val; do
        [[ -z "$val" ]] && continue
        ((total_count++))
        [[ "$val" == "0.0.0.0" ]] && ((zero_count++))
    done <<< "$(echo "$data" | grep -oE '"(server|address|add)"[[:space:]]*:[[:space:]]*"[^"]*"' | grep -oP '"[^"]*"$' | tr -d '"')"

    while IFS= read -r val; do
        [[ -z "$val" ]] && continue
        ((total_count++))
        [[ "$val" == "0.0.0.0" ]] && ((zero_count++))
    done <<< "$(echo "$data" | grep -E '^\s+server:\s' | awk '{print $2}' | tr -d '\r')"

    [[ $total_count -gt 0 && $zero_count -eq $total_count ]]
}

# ═══════════════════════════════════════
# ЗАГРУЗКА ПОДПИСКИ
# ═══════════════════════════════════════

fetch_subscription() {
    local url="$1"
    local domain=""

    if [[ "$url" =~ ^https?://([^/:]+) ]]; then
        domain="${BASH_REMATCH[1]}"
    fi

    local ip=""
    if [[ -n "$domain" ]]; then
        ip=$(resolve_doh "$domain")
        [[ -n "$ip" ]] && echo -e "${C}==> Резолв DNS (DoH)... ${ip}${NC}" >&2
    fi

    local resolve_opt=""
    [[ -n "$domain" && -n "$ip" ]] && resolve_opt="--resolve ${domain}:443:${ip}"

    local base_url="" token=""
    if [[ "$url" =~ ^(https?://[^/]+)(/.+)?$ ]]; then
        base_url="${BASH_REMATCH[1]}"
        token="${BASH_REMATCH[2]#/}"
    fi
    echo -e "${C}Домен: ${domain}${NC}" >&2
    echo -e "${C}Токен: ${token}${NC}" >&2

    declare -a TRY_URLS=("$url")
    if [[ -n "$base_url" && -n "$token" ]]; then
        TRY_URLS+=(
            "$base_url/api/sub/$token"
            "$base_url/sub/$token"
            "$base_url/api/sub/$token/sing-box"
            "$base_url/api/sub/$token/v2ray"
            "$base_url/api/sub/$token/clash"
            "$base_url/api/sub/$token/outline"
            "$base_url/sub/$token/sing-box"
            "$base_url/sub/$token/v2ray"
            "$base_url/sub/$token/clash"
        )
    fi

    declare -a USER_AGENTS=(
        "Clash.Meta"
        "sing-box/1.12"
        "v2rayNG/1.9.8"
        "Happ/2.0.5"
        "Stash"
        "Shadowrocket/2090"
        ""
    )

    local best_result="" best_ua="" best_size=0 best_url=""

    for try_url in "${TRY_URLS[@]}"; do
        for ua in "${USER_AGENTS[@]}"; do
            local label="${ua:-[no-UA]}"
            echo -ne "\r${DIM}  Пробуем: ${try_url##*/} (UA: $label)...${NC}                              " >&2

            local result
            local curl_opts="-sL -k --compressed --connect-timeout 8 --max-time 20"
            [[ -n "$resolve_opt" ]] && curl_opts+=" $resolve_opt"
            [[ -n "$ua" ]] && curl_opts+=" -A \"$ua\""

            result=$(eval curl $curl_opts "\"$try_url\"" 2>/dev/null)
            local size=${#result}

            echo "$result" | head -1 | grep -qiE '<html|<!doctype|<head|404|not found' && continue
            [[ $size -lt 30 ]] && continue

            if check_encrypted "$result"; then
                if [[ $size -gt $best_size ]]; then
                    best_result="$result"
                    best_ua="$label"
                    best_size=$size
                    best_url="$try_url"
                fi
                continue
            fi

            local useful=0
            echo "$result" | grep -qE '(json://throne|vless://|vmess://|trojan://|ss://|hysteria|"server"|server:)' && useful=1

            if [[ $useful -eq 0 ]]; then
                local decoded=$(safe_b64_decode "$result")
                if [[ -n "$decoded" ]]; then
                    echo "$decoded" | grep -qE '(json://throne|vless://|vmess://|trojan://|ss://|hysteria|"server")' && useful=1
                fi
            fi

            if [[ $useful -eq 1 ]]; then
                echo "" >&2
                echo -e "${G}==> Загрузка подписки... OK${NC} (${size} bytes, UA: ${label})" >&2
                echo "${result}|||${label}|||${try_url}"
                return 0
            fi

            if [[ $size -gt $best_size ]]; then
                best_result="$result"
                best_ua="$label"
                best_size=$size
                best_url="$try_url"
            fi
        done
    done

    echo "" >&2

    if [[ $best_size -gt 20 ]]; then
        echo -e "${G}==> Загрузка подписки... OK${NC} (${best_size} bytes, UA: ${best_ua})" >&2
        echo "${best_result}|||${best_ua}|||${best_url}"
        return 0
    fi

    echo -e "${R}==> Загрузка подписки... FAILED${NC}" >&2
    return 1
}

# ═══════════════════════════════════════
# ПОИСК НОД ЧЕРЕЗ CRT.SH
# ═══════════════════════════════════════

find_nodes_by_domain() {
    local domain="$1"
    local nodes=""

    local base_domain=""
    if [[ "$domain" =~ ([^.]+\.[^.]+)$ ]]; then
        base_domain="${BASH_REMATCH[1]}"
    fi
    [[ -z "$base_domain" ]] && base_domain="$domain"

    echo -e "${C}==> Поиск поддоменов через crt.sh для ${base_domain}...${NC}" >&2

    local crt_result
    crt_result=$(curl -s --connect-timeout 15 --max-time 30 \
        "https://crt.sh/?q=%25.${base_domain}&output=json" 2>/dev/null)

    if [[ -n "$crt_result" && "$crt_result" != "null" && ${#crt_result} -gt 10 ]]; then
        if [[ $HAS_JQ -eq 1 ]]; then
            nodes=$(echo "$crt_result" | jq -r '.[].name_value' 2>/dev/null | \
                sed 's/\*\.//g' | tr ' ' '\n' | sort -u)
        else
            nodes=$(echo "$crt_result" | grep -oE '"name_value":"[^"]+"' | \
                cut -d'"' -f4 | sed 's/\*\.//g' | sort -u)
        fi

        local count=$(echo "$nodes" | grep -c .)
        echo -e "${G}==> Найдено поддоменов: ${count}${NC}" >&2
    else
        echo -e "${Y}==> crt.sh не вернул результатов${NC}" >&2
        nodes="$domain"
    fi

    nodes+=$'\n'"$domain"
    echo "$nodes" | sort -u | grep -v '^$'
}

# ═══════════════════════════════════════
# ОСНОВНОЙ КОД
# ═══════════════════════════════════════

DOMAIN=""
TOKEN=""
SUBSCRIPTION_ENCRYPTED=0
SUB_DOMAIN=""

if [[ $INPUT == http* ]]; then
    if [[ "$INPUT" =~ ^https?://([^/:]+)(/.+)?$ ]]; then
        DOMAIN="${BASH_REMATCH[1]}"
        TOKEN="${BASH_REMATCH[2]#/}"
        SUB_DOMAIN="$DOMAIN"
    fi

    echo ""

    FETCH_RESULT=$(fetch_subscription "$INPUT")
    if [[ -z "$FETCH_RESULT" ]]; then
        echo -e "${R}Сервер не вернул данных.${NC}"
        echo -e "${Y}Переключаемся на режим поиска по домену...${NC}\n"
        SUBSCRIPTION_ENCRYPTED=1
    else
        BODY=$(echo "$FETCH_RESULT" | sed 's/|||[^|]*|||[^|]*$//')
        UA_USED=$(echo "$FETCH_RESULT" | grep -oP '\|\|\|[^|]+\|\|\|' | tr -d '|')

        if check_encrypted "$BODY"; then
            SUBSCRIPTION_ENCRYPTED=1
        fi
    fi

    NODES_LIST=""

    if [[ $SUBSCRIPTION_ENCRYPTED -eq 0 && -n "$BODY" ]]; then
        NODES_LIST=$(parse_nodes "$BODY")
        NODES_LIST+=$'\n'

        NODE_COUNT=$(echo "$NODES_LIST" | sort -u | grep -v '^$' | wc -l)
        if [[ $NODE_COUNT -lt 2 ]]; then
            DECODED=$(safe_b64_decode "$BODY")
            if [[ -n "$DECODED" && "$DECODED" != "$BODY" ]]; then
                echo -e "${C}==> Base64 декодировано (${#DECODED} bytes)${NC}"
                PARSED=$(parse_nodes "$DECODED")
                NODES_LIST+="$PARSED"$'\n'

                DECODED2=$(safe_b64_decode "$DECODED")
                if [[ -n "$DECODED2" && "$DECODED2" != "$DECODED" ]]; then
                    echo -e "${C}==> Base64 двойное декодирование${NC}"
                    PARSED2=$(parse_nodes "$DECODED2")
                    NODES_LIST+="$PARSED2"$'\n'
                fi
            fi
        fi

        NODES_LIST=$(echo "$NODES_LIST" | sort -u | grep -v '^$' | \
            grep -vE '^[0-9]+$' | \
            grep -vE '^(0\.0\.0\.0|null|true|false|localhost|example\.com|dns)$' | \
            grep -vE '^\.' | \
            grep -vE '^#' | \
            grep -vE '^(dns|routing|rules|domain|network|geosite|geoip|private|direct|proxy|socks|freedom|blackhole)$' | \
            grep -E '(\.[a-zA-Z]+$|^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$)')

        NODE_COUNT=$(echo "$NODES_LIST" | grep -c . 2>/dev/null)

        if [[ $NODE_COUNT -gt 0 ]]; then
            echo -e "${G}==> Подписка расшифрована! Найдено хостов: ${NODE_COUNT}${NC}"
        else
            echo -e "${Y}==> Подписка не содержит незашифрованных адресов${NC}"
            SUBSCRIPTION_ENCRYPTED=1
        fi
    fi

    if [[ $SUBSCRIPTION_ENCRYPTED -eq 1 && -n "$DOMAIN" ]]; then
        echo ""
        echo -e "${W}═══════════════════════════════════════════════════════════${NC}"
        echo -e "${W}  Подписка зашифрована Remnawave — адреса серверов скрыты  ${NC}"
        echo -e "${W}  Ищем ноды через CT-логи (crt.sh) по домену ${DOMAIN}    ${NC}"
        echo -e "${W}═══════════════════════════════════════════════════════════${NC}"
        echo ""

        DOMAIN_NODES=$(find_nodes_by_domain "$DOMAIN")

        if [[ -n "$DOMAIN_NODES" ]]; then
            if [[ -n "$NODES_LIST" ]]; then
                NODES_LIST+=$'\n'"$DOMAIN_NODES"
            else
                NODES_LIST="$DOMAIN_NODES"
            fi
        fi

        NODES_LIST=$(echo "$NODES_LIST" | sort -u | grep -v '^$' | \
            grep -vE '^(0\.0\.0\.0|null|localhost)$')
    fi

else
    DOMAIN="$INPUT"
    NODES_LIST=$(find_nodes_by_domain "$DOMAIN")
fi

# ═══════════════════════════════════════
# РЕЗОЛВИНГ DNS
# ═══════════════════════════════════════

declare -A IP_HOSTS
declare -A IP_ROLE
declare -A HOST_IP
FINAL_IPS=""

if [[ -n "$NODES_LIST" ]]; then
    echo ""
    echo -ne "${B}==> Резолвинг DNS нод...${NC}"
    TOTAL_HOSTS=$(echo "$NODES_LIST" | wc -l)
    CURRENT=0
    RESOLVED=0
    SKIPPED_DNS=0

    while IFS= read -r d; do
        d=$(echo "$d" | xargs 2>/dev/null)
        [[ -z "$d" ]] && continue
        ((CURRENT++))
        echo -ne "\r${B}==> Резолвинг DNS... ${NC}[$CURRENT/$TOTAL_HOSTS] $d                              "

        # Классификация — НЕ используем local в основном теле
        _role=$(classify_domain "$d")

        IP=$(resolve_doh "$d")
        if [[ -n "$IP" && "$IP" != "0.0.0.0" ]]; then
            if is_dns_ip "$IP"; then
                ((SKIPPED_DNS++))
                continue
            fi

            ((RESOLVED++))
            HOST_IP["$d"]="$IP"

            if [[ -n "${IP_HOSTS[$IP]}" ]]; then
                IP_HOSTS[$IP]="${IP_HOSTS[$IP]}, $d"
            else
                IP_HOSTS[$IP]="$d"
            fi

            _current_role="${IP_ROLE[$IP]}"
            if [[ -z "$_current_role" ]]; then
                IP_ROLE[$IP]="$_role"
            elif [[ "$_role" == "vpn-node" ]]; then
                IP_ROLE[$IP]="vpn-node"
            elif [[ "$_role" == "cdn-node" && "$_current_role" != "vpn-node" ]]; then
                IP_ROLE[$IP]="cdn-node"
            fi

            FINAL_IPS+="$IP "
        fi
    done <<< "$NODES_LIST"

    _skip_msg=""
    [[ $SKIPPED_DNS -gt 0 ]] && _skip_msg=", пропущено DNS-IP: $SKIPPED_DNS"
    echo -e "\r${B}==> Резолвинг DNS... ${G}OK${NC} (отрезолвлено: $RESOLVED/$TOTAL_HOSTS${_skip_msg})                              "
fi

NODES=($(echo "$FINAL_IPS" | tr ' ' '\n' | sort -u))

if [[ ${#NODES[@]} -eq 0 ]]; then
    echo -e "\n${R}╔════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${R}║                    Серверы не найдены                          ║${NC}"
    echo -e "${R}╚════════════════════════════════════════════════════════════════╝${NC}"
    echo -e "${Y}Найденные хосты (без успешного DNS резолва):${NC}"
    echo "$NODES_LIST" | head -20
    exit 1
fi

echo -e "${G}==> Найдено уникальных IP: ${#NODES[@]}${NC}\n"

# ═══════════════════════════════════════
# АУДИТ УЗЛОВ
# ═══════════════════════════════════════

printf "${B}%-17s | %-40s | %-6s | %-4s | %-12s | %-8s | %s${NC}\n" "IP Адрес" "Хост / Домен" "Статус" "Гео" "ASN" "Роль" "Вердикт"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

ALIVE_COUNT=0
BLOCKED_COUNT=0
declare -A COUNTRY_STATS

for ip in "${NODES[@]}"; do
    _name="${IP_HOSTS[$ip]}"
    _role="${IP_ROLE[$ip]}"

    # Проверка порта 443
    if timeout 3 bash -c "echo >/dev/tcp/$ip/443" 2>/dev/null; then
        ST="OK"
        ((ALIVE_COUNT++))
    else
        ST="BANNED"
        ((BLOCKED_COUNT++))
    fi

    # GeoIP
    RAW=$(curl -s --connect-timeout 3 --max-time 5 "http://ip-api.com/csv/$ip?fields=countryCode,as" 2>/dev/null)
    CO=$(echo "$RAW" | cut -d',' -f1 | tr -d '"')
    AS=$(echo "$RAW" | cut -d',' -f2 | tr -d '"')
    AS_NUM=$(echo "$AS" | grep -oE '^AS[0-9]+')
    [[ -z "$CO" || "$CO" == "fail" ]] && CO="??"
    [[ -z "$AS_NUM" ]] && AS_NUM="AS???"

    COUNTRY_STATS[$CO]=$(( ${COUNTRY_STATS[$CO]:-0} + 1 ))

    # Роль (human-readable)
    _role_label=""
    case "$_role" in
        vpn-node)     _role_label="VPN"    ;;
        cdn-node)     _role_label="CDN"    ;;
        panel)        _role_label="Panel"  ;;
        subscription) _role_label="Sub"    ;;
        root)         _role_label="Root"   ;;
        cdn)          _role_label="CDN-S"  ;;
        *)            _role_label="—"      ;;
    esac

    # Если RU + bypass → Bypass
    if [[ "$CO" == "RU" && "$_name" =~ bypass ]]; then
        _role_label="Bypass"
    fi

    VERDICT=$([[ "$ST" == "OK" ]] && echo "✓ Alive" || echo "✗ Blocked")
    COLOR=$([[ "$ST" == "OK" ]] && echo "$G" || echo "$R")

    _ROLE_COLOR="$NC"
    case "$_role_label" in
        VPN|CDN)   _ROLE_COLOR="$G"  ;;
        Bypass)    _ROLE_COLOR="$C"  ;;
        Panel|Sub) _ROLE_COLOR="$DIM" ;;
    esac

    _short_name="$_name"
    [[ ${#_short_name} -gt 40 ]] && _short_name="${_short_name:0:37}..."

    printf "${COLOR}%-17s${NC} | %-40s | ${COLOR}%-6s${NC} | [%-2s] | %-12s | ${_ROLE_COLOR}%-8s${NC} | %s\n" \
        "$ip" "$_short_name" "$ST" "$CO" "$AS_NUM" "$_role_label" "$VERDICT"
done

# ═══════════════════════════════════════
# ИТОГ
# ═══════════════════════════════════════

echo ""
TOTAL=${#NODES[@]}

echo -e "${B}╔════════════════════════════════════════════╗${NC}"
echo -e "${B}║              Аудит завершён                ║${NC}"
echo -e "${B}╠════════════════════════════════════════════╣${NC}"
printf  "${B}║${NC}  Всего IP:   %-5s                         ${B}║${NC}\n" "$TOTAL"
printf  "${B}║${NC}  ${G}Alive:     %-5s${NC}                         ${B}║${NC}\n" "$ALIVE_COUNT"
printf  "${B}║${NC}  ${R}Blocked:   %-5s${NC}                         ${B}║${NC}\n" "$BLOCKED_COUNT"

if [[ ${#COUNTRY_STATS[@]} -gt 0 ]]; then
    echo -e "${B}╠════════════════════════════════════════════╣${NC}"
    echo -e "${B}║${NC}  ${W}Страны:${NC}                                   ${B}║${NC}"
    for co in $(echo "${!COUNTRY_STATS[@]}" | tr ' ' '\n' | sort); do
        cnt=${COUNTRY_STATS[$co]}
        printf  "${B}║${NC}    [%-2s] — %d серверов                       ${B}║${NC}\n" "$co" "$cnt"
    done
fi

if [[ $SUBSCRIPTION_ENCRYPTED -eq 1 ]]; then
    echo -e "${B}╠════════════════════════════════════════════╣${NC}"
    echo -e "${B}║${NC}  ${Y}⚠ Подписка зашифрована (Remnawave)${NC}       ${B}║${NC}"
    echo -e "${B}║${NC}  ${Y}  Ноды найдены через CT-логи (crt.sh)${NC}    ${B}║${NC}"
    echo -e "${B}║${NC}  ${DIM}  Panel/Sub/Root — служебные серверы${NC}      ${B}║${NC}"
    echo -e "${B}║${NC}  ${C}  Bypass — RU-серверы обхода блокировок${NC}   ${B}║${NC}"
    echo -e "${B}║${NC}  ${G}  VPN/CDN — выходные ноды за рубежом${NC}     ${B}║${NC}"
fi
echo -e "${B}╚════════════════════════════════════════════╝${NC}"