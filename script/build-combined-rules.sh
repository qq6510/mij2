#!/bin/bash
set -euo pipefail
export PYTHONIOENCODING=utf-8

# 1. 切换到脚本所在绝对路径
cd "$(cd "$(dirname "$0")" && pwd)"

log()   { echo "$(date '+%Y-%m-%d %H:%M:%S') [INFO] $*"; }
warn()  { echo "$(date '+%Y-%m-%d %H:%M:%S') [WARN] $*" >&2; }
error() { echo "$(date '+%Y-%m-%d %H:%M:%S') [ERROR] $*" >&2; }

# 2. 安全创建随机临时工作区（校验 /dev/shm 可写性并避免可预测 PID 路径）(F-04)
if [[ -d "/dev/shm" && -w "/dev/shm" ]]; then
    WORK_DIR="$(mktemp -d /dev/shm/mihomo_rules.XXXXXX)"
else
    WORK_DIR="$(mktemp -d ./temp_build.XXXXXX)"
fi
STAGING_DIR="$WORK_DIR/staging"
mkdir -p "$STAGING_DIR/txt"

MIHOMO_TOOL="$WORK_DIR/mihomo"
MIHOMO_VERSION="${MIHOMO_VERSION:-v1.19.27}"
MIHOMO_SHA256="${MIHOMO_SHA256:-}"                   # 可选：显式锁定目标架构 .gz 的 SHA256
REQUIRE_MIHOMO_SHA256="${REQUIRE_MIHOMO_SHA256:-0}"  # CI 中设为 1 强制要求校验通过
STRICT_DOWNLOAD="${STRICT_DOWNLOAD:-1}"              # 1: 任一上游源下载失败即中止该组

cleanup() {
    rm -rf "$WORK_DIR" "../txt/."*"_Mihomo.txt.tmp.$$" "../."*"_Mihomo.mrs.tmp.$$" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# 3. 规则组声明（已规范化上游 URL，去除冗余 refs/heads/ 与 302 重定向）
declare -A RULES=(
    [Ad]="sort-adblock.py
        https://raw.githubusercontent.com/Cats-Team/dns-filter/main/abp.txt
        https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt
        https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblockdnslite.txt
        https://gist.githubusercontent.com/qq6510/45173fd5128994bfbe0add665dec8b19/raw/xiaomi.txt
    "
    [AI]="sort-clash.py
        https://raw.githubusercontent.com/QuixoticHeart/rule-set/ruleset/meta/domain/ai.list
        https://gist.githubusercontent.com/qq6510/c336dd2875fbf04fb50e1016783592d4/raw/Copilot.list
    "
    [zhi]="sort-clash.py
        https://gist.githubusercontent.com/qq6510/6dbc21f01af78b3a239064d86995fa5f/raw/zh.txt
        https://raw.githubusercontent.com/QuixoticHeart/rule-set/ruleset/meta/domain/fake-ip-filter.list
        https://raw.githubusercontent.com/666OS/rules/release/mihomo/domain/Direct.txt
        https://raw.githubusercontent.com/QuixoticHeart/rule-set/ruleset/meta/domain/iplocation-direct.list
        https://raw.githubusercontent.com/QuixoticHeart/rule-set/ruleset/meta/domain/onedrive.list
    "
    [Proxy]="sort-clash.py
        https://raw.githubusercontent.com/QuixoticHeart/rule-set/ruleset/meta/domain/gfw.list
        https://raw.githubusercontent.com/QuixoticHeart/rule-set/ruleset/meta/domain/socialmedia.list
        https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo-lite/geosite/proxy.list
        https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/gfw.txt
    "
)

# 4. 下载并校验 Mihomo 核心 SHA256 摘要（防范二进制供应链篡改）(F-04)
verify_mihomo_archive() {
    local archive_path=$1
    local asset_name=$2
    local expected_sha="$MIHOMO_SHA256"

    if [[ -z "$expected_sha" ]]; then
        local api_url="https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/${MIHOMO_VERSION}"
        local api_headers=(-H "Accept: application/vnd.github+json")
        if [[ -n "${GITHUB_TOKEN:-}" ]]; then
            api_headers+=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
        fi

        local release_json=""
        if release_json="$(curl -fsSL --retry 2 --max-time 20 "${api_headers[@]}" "$api_url" 2>/dev/null)"; then
            expected_sha="$(python3 -c '
import json, sys
asset_name = sys.argv[1]
data = json.load(sys.stdin)
for asset in data.get("assets", []):
    if asset.get("name") == asset_name:
        digest = asset.get("digest") or ""
        if digest.startswith("sha256:"):
            print(digest.split(":", 1)[1].strip().lower())
            break
' "$asset_name" <<< "$release_json" 2>/dev/null || true)"
        fi
    fi

    if [[ -n "$expected_sha" ]]; then
        if ! printf '%s  %s\n' "$expected_sha" "$archive_path" | sha256sum -c - >/dev/null 2>&1; then
            error "Mihomo 压缩包 SHA256 校验失败！（期望: ${expected_sha}）"
            exit 1
        fi
        log "Mihomo 压缩包 SHA256 校验通过 (${expected_sha:0:12}...)。"
    elif [[ "$REQUIRE_MIHOMO_SHA256" == "1" ]]; then
        error "未能获取 Mihomo (${asset_name}) 的官方 SHA256 摘要且 REQUIRE_MIHOMO_SHA256=1，已中止。"
        exit 1
    else
        warn "未获取到官方 SHA256 摘要（可设置 GITHUB_TOKEN 或 MIHOMO_SHA256 启用强校验），继续解压。"
    fi
}

setup_mihomo_tool() {
    local arch
    arch="$(uname -m)"

    case "$arch" in
        x86_64)  arch="amd64" ;;
        aarch64) arch="arm64" ;;
        armv7l)  arch="armv7" ;;
        *) error "不支持的架构: $arch"; exit 1 ;;
    esac

    local asset_name="mihomo-linux-${arch}-${MIHOMO_VERSION}.gz"
    local archive_path="$WORK_DIR/${asset_name}"
    local download_url="https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/${asset_name}"

    log "部署 Mihomo 核心工具 (${arch}, ${MIHOMO_VERSION})..."
    if ! curl -fsSL --retry 3 --max-time 60 -o "$archive_path" "$download_url"; then
        error "下载 Mihomo 工具失败: $download_url"
        exit 1
    fi

    verify_mihomo_archive "$archive_path" "$asset_name"

    if ! gunzip -c "$archive_path" > "$MIHOMO_TOOL"; then
        error "解压 Mihomo 工具失败: $archive_path"
        exit 1
    fi
    rm -f "$archive_path"
    chmod +x "$MIHOMO_TOOL"
}

# 5. 组级处理函数（阶段一：仅写入临时暂存区 STAGING_DIR，不触碰仓库目录）(F-04)
process_rules() {
    local name=$1
    local script=$2
    shift 2
    local urls=("$@")

    local group_dir="$WORK_DIR/$name"
    mkdir -p "$group_dir"

    local domain_file="$group_dir/domain.txt"
    local mihomo_txt_file="$STAGING_DIR/txt/${name}_Mihomo.txt"
    local mihomo_mrs_file="$STAGING_DIR/${name}_Mihomo.mrs"

    log "[$name] 开始处理组任务（共 ${#urls[@]} 个上游源）..."

    if [[ ${#urls[@]} -eq 0 ]]; then
        warn "[$name] 未包含有效 URL，略过。"
        return 0
    fi

    # 5.1 高并发 HTTP/2 下载
    local curl_cmd=(curl --parallel --parallel-immediate --http2 --compressed --max-time 30 --retry 3 -fsSL)
    local idx=1
    for url in "${urls[@]}"; do
        curl_cmd+=("-o" "$group_dir/${idx}.tmp" "$url")
        idx=$((idx + 1))
    done

    if ! "${curl_cmd[@]}"; then
        if [[ "$STRICT_DOWNLOAD" == "1" ]]; then
            error "[$name] 存在上游源下载失败（STRICT_DOWNLOAD=1），中止该组以防规则集残缺。"
            return 1
        fi
        warn "[$name] 部分 URL 下载失败或超时，将使用已成功下载的数据继续..."
    fi

    # 5.2 拼合文本并清洗 CR 换行符
    : > "$domain_file"
    local loaded_sources=0
    for ((i=1; i<idx; i++)); do
        local tmp_file="$group_dir/${i}.tmp"
        if [[ -s "$tmp_file" ]]; then
            tr -d '\r' < "$tmp_file" >> "$domain_file"
            printf '\n' >> "$domain_file"
            loaded_sources=$((loaded_sources + 1))
        elif [[ "$STRICT_DOWNLOAD" == "1" ]]; then
            error "[$name] 第 ${i} 个上游源为空（${urls[$((i-1))]}），中止该组。"
            return 1
        fi
    done

    if [[ "$loaded_sources" -eq 0 || ! -s "$domain_file" ]]; then
        error "[$name] 未获取到任何有效规则内容，中止该组。"
        return 1
    fi

    # 5.3 调用 Python 脚本直接产出 Mihomo domain 格式
    if [[ ! -f "$script" ]]; then
        error "[$name] 找不到指定脚本: $script"
        return 1
    fi

    local py_args=("$domain_file" -f mihomo -o "$mihomo_txt_file")
    if [[ "$script" == "sort-adblock.py" ]]; then
        # 保留 .co/.ly/.to/.us/.uk/.de/.fr/.nl/.ws 全球高频追踪与短链域
        py_args+=(--keep-global-cctlds --max-collapse 2000)
    else
        # 放行安全白名单内的品牌/内网单标签域（AI/Proxy 默认 auto->leading 保留 .domain 语义）
        py_args+=(--allow-special-tlds --max-collapse 1000)
        if [[ "$name" == "zhi" ]]; then
            # 主配置未在 DNS 段单独引用 fake-ip-filter，保留 zhi 组内全段通配规则
            py_args+=(--wildcard-mode all)
        fi
    fi

    if ! python3 "$script" "${py_args[@]}"; then
        error "[$name] $script 执行失败，跳过编译步骤。"
        return 1
    fi

    # 5.4 编译为 Mihomo .mrs 二进制规则集
    if ! "$MIHOMO_TOOL" convert-ruleset domain text "$mihomo_txt_file" "$mihomo_mrs_file"; then
        error "[$name] Mihomo 编译 ruleset 失败。"
        return 1
    fi

    log "[$name] 暂存构建完成！（来源: ${loaded_sources}/${#urls[@]}）"
}

# 6. 阶段二：全部组成功后，同文件系统原子替换归档至仓库目录 (F-04)
commit_staged_outputs() {
    mkdir -p ../txt
    local name
    for name in "${!RULES[@]}"; do
        local src_txt="$STAGING_DIR/txt/${name}_Mihomo.txt"
        local src_mrs="$STAGING_DIR/${name}_Mihomo.mrs"
        [[ -f "$src_txt" && -f "$src_mrs" ]] || continue

        local tmp_txt="../txt/.${name}_Mihomo.txt.tmp.$$"
        local tmp_mrs="../.${name}_Mihomo.mrs.tmp.$$"

        cp -f "$src_txt" "$tmp_txt"
        cp -f "$src_mrs" "$tmp_mrs"
        mv -f "$tmp_txt" "../txt/${name}_Mihomo.txt"
        mv -f "$tmp_mrs" "../${name}_Mihomo.mrs"
    done
}

# --- 主程序入口 ---
setup_mihomo_tool

log "启动规则全并发处理引擎..."

pids=()
names=()
for name in "${!RULES[@]}"; do
    mapfile -t lines < <(awk 'NF { $1=$1; print }' <<< "${RULES[$name]}")
    script="${lines[0]}"
    urls=("${lines[@]:1}")

    process_rules "$name" "$script" "${urls[@]}" &
    pids+=("$!")
    names+=("$name")
done

# 严格收集每个后台并发任务的退出码，任一组失败则完全不写入仓库
failed=0
for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then
        error "[${names[$i]}] 规则组构建失败！"
        failed=1
    fi
done

if [[ "$failed" -ne 0 ]]; then
    error "存在失败的规则组，已中止归档，仓库现有规则未被修改。"
    exit 1
fi

commit_staged_outputs
log "全部规则组构建并原子归档完毕！"
