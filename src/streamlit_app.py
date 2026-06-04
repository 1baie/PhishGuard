"""
streamlit_app.py - AI钓鱼邮件检测器 Web界面

启动方式：
    streamlit run src/streamlit_app.py
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st

# 必须在任何其他streamlit命令之前设置页面配置
st.set_page_config(
    page_title="PhishGuard - AI钓鱼邮件检测器",
    page_icon="🛡️",
    layout="centered",
)

from src.phishing_detector import PhishingDetector, LLMAnalyzer, FeatureExtractor

# ============ 页面样式 ============

st.markdown("""
<style>
    .main > div { padding: 2rem 1rem; }
    .stTextArea textarea { font-size: 14px; }
    .block-container { max-width: 800px; }
    .risk-safe { color: #16a34a; font-weight: bold; }
    .risk-suspicious { color: #ea580c; font-weight: bold; }
    .risk-dangerous { color: #dc2626; font-weight: bold; }
    div[data-testid="stMetricValue"] { font-size: 2rem; }
</style>
""", unsafe_allow_html=True)


# ============ 会话状态初始化 ============

if "detector" not in st.session_state:
    st.session_state.detector = None
if "result" not in st.session_state:
    st.session_state.result = None
if "use_llm" not in st.session_state:
    st.session_state.use_llm = True
if "llm_available" not in st.session_state:
    st.session_state.llm_available = False


# ============ 侧边栏配置 ============

with st.sidebar:
    st.title("⚙️ 配置")
    st.divider()

    # API Key 设置
    api_key = st.text_input(
        "OpenAI API Key",
        type="password",
        value=os.getenv("OPENAI_API_KEY", ""),
        help="从 platform.openai.com/api-keys 获取。不填则仅使用规则检测。"
    )
    api_base = st.text_input(
        "API Base URL（可选）",
        value=os.getenv("LOCAL_API_BASE", ""),
        placeholder="例如 http://localhost:11434/v1",
        help="使用 Ollama 等本地模型时填写"
    )
    model_name = st.text_input(
        "模型名称",
        value=os.getenv("LOCAL_MODEL_NAME", "gpt-4o-mini"),
        help="OpenAI模型或本地模型名称"
    )

    use_llm = st.checkbox("启用AI分析", value=bool(api_key), help="勾选后将调用AI模型进行语义分析")

    st.divider()
    st.caption("🛡️ PhishGuard v1.0")
    st.caption("— 基于AI的钓鱼邮件检测工具")

    # 初始化检测器
    if st.button("🔄 初始化检测器", type="primary", use_container_width=True):
        with st.spinner("正在初始化..."):
            try:
                llm = None
                if use_llm and api_key:
                    llm = LLMAnalyzer(api_key=api_key, model=model_name, api_base=api_base or None)
                    st.session_state.llm_available = True
                else:
                    st.session_state.llm_available = False

                st.session_state.detector = PhishingDetector(use_llm=use_llm and bool(api_key), llm_analyzer=llm)
                st.session_state.use_llm = use_llm
                st.success("✅ 检测器初始化成功！")
            except Exception as e:
                st.error(f"❌ 初始化失败：{e}")


# ============ 主界面 ============

st.title("🛡️ PhishGuard")
st.markdown("### AI驱动的钓鱼邮件与恶意链接检测器")
st.divider()

# === 输入区域 ===

tab1, tab2 = st.tabs(["📧 检测邮件内容", "🔗 检测URL"])

with tab1:
    email_input = st.text_area(
        "粘贴邮件内容（支持纯文本和HTML邮件）",
        height=250,
        placeholder="将可疑邮件内容粘贴到这里...\n\n例如：\nFrom: security@bank0famerica.com\nSubject: 紧急：您的账户已被限制\n\n尊敬的客户，\n我们检测到您的账户出现异常登录...",
        key="email_input"
    )

    col1, col2, col3 = st.columns([1, 1, 1])
    with col2:
        detect_email_btn = st.button("🔍 检测邮件", type="primary", use_container_width=True)

with tab2:
    url_input = st.text_input(
        "输入可疑URL",
        placeholder="例如：http://bit.ly/3xK9mZq 或 http://192.168.1.1/login",
        key="url_input"
    )

    col1, col2, col3 = st.columns([1, 1, 1])
    with col2:
        detect_url_btn = st.button("🔍 检测URL", type="primary", use_container_width=True)


# ============ 检测逻辑 ============

def run_detection(input_type: str, content: str):
    """执行检测并显示结果"""
    if st.session_state.detector is None:
        st.warning("⚠️ 请先在侧边栏配置并初始化检测器")
        return

    with st.spinner("正在分析..."):
        if input_type == "email":
            result = st.session_state.detector.detect_email(content)
        else:
            result = st.session_state.detector.detect_url(content)

    st.session_state.result = result
    display_result(result, input_type)


def display_result(result, input_type: str):
    """显示检测结果"""
    st.divider()
    st.markdown("## 📊 检测结果")
    st.divider()

    risk_icons = {"safe": "✅", "suspicious": "⚠️", "dangerous": "🚨"}
    risk_labels = {"safe": "安全", "suspicious": "可疑", "dangerous": "危险"}
    risk_colors = {"safe": "green", "suspicious": "orange", "dangerous": "red"}

    # 风险等级卡片
    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("判定结果", f"{risk_icons[result.risk_level]} {risk_labels[result.risk_level]}")
    with col2:
        st.metric("置信度", f"{result.confidence:.1%}")
    with col3:
        st.metric("是否为钓鱼", "是 ⚠️" if result.is_phishing else "否 ✅")

    # 风险条
    pct = result.confidence * 100
    bar_color = risk_colors[result.risk_level]
    st.markdown(f"""
    <div style="background: #e5e7eb; border-radius: 10px; height: 20px; margin: 10px 0;">
        <div style="background: {bar_color}; width: {pct}%; height: 100%; border-radius: 10px; text-align: center; color: white; font-size: 12px; line-height: 20px;">
            {pct:.0f}%
        </div>
    </div>
    """, unsafe_allow_html=True)

    # 检测原因
    if result.reasons:
        st.markdown("### 🔍 检测依据")
        for reason in result.reasons:
            st.markdown(f"- ⚡ {reason}")
    else:
        st.markdown("### 🔍 检测依据")
        st.markdown("- ✅ 未发现明显钓鱼特征")

    # 特征详情
    with st.expander("📋 详细特征分析", expanded=False):
        if result.features:
            features = result.features
            # 过滤显示友好名称
            friendly_names = {
                "domain": "域名",
                "has_ip": "使用IP地址",
                "long_url": "URL过长",
                "has_at_symbol": "包含@符号",
                "has_double_slash_redirect": "双重斜杠跳转",
                "num_dots": "点号数量",
                "is_shortened": "短链接",
                "suspicious_tld": "可疑顶级域",
                "has_hyphen": "域名含连字符",
                "uses_https": "使用HTTPS",
                "url_count": "包含链接数",
                "suspicious_url_count": "可疑链接数",
                "urgency_count": "紧急词汇数",
                "financial_count": "财务词汇数",
                "phishing_verb_count": "诱导动词数",
                "has_misspelled_brand": "拼写错误品牌名",
                "has_html": "包含HTML代码",
            }
            for key, val in features.items():
                if key in ("domain", "suspicious_urls") or key.startswith("_"):
                    continue
                label = friendly_names.get(key, key)
                if isinstance(val, bool):
                    st.write(f"- **{label}**: {'是 ⚠️' if val else '否 ✅'}")
                elif isinstance(val, (int, float)):
                    st.write(f"- **{label}**: {val}")

            if features.get("domain"):
                st.write(f"- **域名**: `{features['domain']}`")
            if features.get("suspicious_urls"):
                st.write(f"- **可疑链接**:")
                for u in features["suspicious_urls"]:
                    st.write(f"  - `{u}`")

    # LLM分析结果
    if result.llm_analysis:
        with st.expander("🤖 AI分析详情", expanded=False):
            st.json(result.llm_analysis)

    # 错误信息
    if result.error:
        st.error(f"LLM分析出错（不影响规则检测结果）：{result.error}")

    # 建议
    st.divider()
    st.markdown("### 💡 建议")
    if result.risk_level == "dangerous":
        st.error("🚨 **强烈不建议**点击链接或回复此邮件！建议直接删除并报告给安全团队。")
    elif result.risk_level == "suspicious":
        st.warning("⚠️ 请谨慎对待，建议通过官方渠道（而非邮件中的链接）核实信息。")
    else:
        st.success("✅ 未检测到明显风险，但仍需保持警惕。")


# ============ 触发检测 ============

if detect_email_btn and email_input.strip():
    run_detection("email", email_input.strip())

if detect_url_btn and url_input.strip():
    run_detection("url", url_input.strip())


# ============ 底部示例 ============

st.divider()
with st.expander("📝 使用示例（点击展开）", expanded=False):
    st.markdown("""
    ### 示例1：钓鱼邮件
    将以下内容粘贴到邮件检测框试试：
    ```
    From: security@bank0famerica.com
    Subject: 紧急：您的账户已被限制

    尊敬的客户，

    我们检测到您的银行账户出现异常登录活动，
    请立即点击以下链接验证您的身份，否则账户将被永久冻结：

    http://bit.ly/secure-bank-verify

    此致
    银行安全中心
    ```

    ### 示例2：恶意URL
    在URL检测框输入：
    ```
    http://free-download-xyz.tk/important-file
    ```

    ### 示例3：正常邮件
    ```
    From: your-friend@gmail.com
    Subject: 周末聚会

    嘿，这周六晚上有空吗？一起吃饭！
    ```
    """)


# ============ 快速测试按钮 ============

st.divider()
col1, col2, col3 = st.columns(3)
with col2:
    if st.button("🧪 加载示例钓鱼邮件", use_container_width=True):
        sample = """From: security@bank0famerica.com
Subject: 紧急：您的账户已被限制

尊敬的客户，

我们检测到您的银行账户出现异常登录活动，
请立即点击以下链接验证您的身份，否则账户将被永久冻结：

http://bit.ly/secure-bank-verify

此致
银行安全中心"""
        st.session_state.email_input = sample
        st.rerun()
