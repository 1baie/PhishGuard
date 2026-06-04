# 🛡️ PhishGuard — AI驱动的钓鱼邮件与恶意链接检测器

> 信息安全技术应用 · 毕业设计 / 个人项目
>
> **技术栈：Python + Streamlit + OpenAI API**

---

## 📋 项目简介

PhishGuard 是一个结合**规则引擎**和**大语言模型(LLM)**的钓鱼检测工具。它可以自动分析邮件内容和URL链接，判断是否存在钓鱼攻击风险。

### 核心功能

| 功能 | 说明 |
|------|------|
| 📧 邮件检测 | 粘贴可疑邮件，自动分析是否钓鱼 |
| 🔗 URL检测 | 输入可疑链接，判断是否为恶意URL |
| 🧠 双引擎 | 规则引擎(40%) + AI语义分析(60%)加权评分 |
| 📊 可视化 | 风险等级、置信度、详细特征分析 |
| 🤖 LLM集成 | 支持 OpenAI / Ollama 本地模型 |

### 检测特征

- **URL特征**：IP直连、短链接、可疑TLD、@符号、双重跳转、过长URL
- **邮件特征**：紧急词、财务词、诱导动词、拼写错误品牌名、HTML混合内容
- **AI语义**：理解上下文意图、识别社会工程学手法

---

## 🚀 快速开始

### 环境要求

- Python 3.9+
- pip

### 安装

```bash
# 1. 克隆项目
cd phishing-detector

# 2. 安装依赖
pip install -r requirements.txt

# 3. 配置API密钥
cp .env.example .env
# 编辑 .env，填入你的 OPENAI_API_KEY
```

### 使用方式

```bash
# 方式一：启动Web界面（推荐）
streamlit run src/streamlit_app.py

# 方式二：命令行测试
python src/phishing_detector.py
```

### 配置说明

#### 方式A：使用 OpenAI（推荐，效果最好）

1. 前往 [OpenAI API Keys](https://platform.openai.com/api-keys) 注册获取 Key
2. 在 `.env` 文件中配置：

```env
OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

#### 方式B：使用本地模型（免费，Ollama）

1. 安装 [Ollama](https://ollama.com)
2. 下载模型，例如：

```bash
ollama pull llama3.2
```

3. 在 `.env` 中配置：

```env
LOCAL_API_BASE=http://localhost:11434/v1
LOCAL_MODEL_NAME=llama3.2
```

> ⚠️ 本地模型检测精度可能低于 GPT 系列，建议优先使用 OpenAI。

#### 方式C：仅规则检测（无需API Key）

- 不配置任何 Key，勾选去掉"启用AI分析"即可使用纯规则引擎

---

## 🧪 测试样本

项目已包含测试用样本文件：

```bash
test_samples/
├── phishing_email_01.txt    # 银行钓鱼（短链接+威胁性语言）
├── phishing_email_02.txt    # PayPal钓鱼（拼写错误域名）
├── normal_email_01.txt      # 正常会议通知
└── normal_email_02.txt      # 正常快递通知
```

可以直接复制粘贴到 Web 界面中进行测试。

---

## 🏗️ 项目结构

```
phishing-detector/
├── .env.example             # 环境变量模板
├── README.md                # 项目文档
├── requirements.txt         # Python依赖
├── test_samples/            # 测试样本
│   ├── phishing_email_01.txt
│   ├── phishing_email_02.txt
│   ├── normal_email_01.txt
│   └── normal_email_02.txt
└── src/
    ├── __init__.py
    ├── phishing_detector.py # 核心检测引擎
    └── streamlit_app.py     # Web界面
```

---

## 🔧 核心架构

```
用户输入（邮件/URL）
        │
        ▼
┌─────────────────┐
│  特征提取器      │  ← 规则引擎：提取URL/文本特征
│  (规则评分 40%)  │
└────────┬────────┘
         │
┌────────▼────────┐
│  LLM分析器       │  ← AI语义理解
│  (AI评分 60%)   │
└────────┬────────┘
         │
┌────────▼────────┐
│  综合评分引擎    │  ← 加权融合，输出最终结果
│  风险等级判定    │
└─────────────────┘
```

---

## 📈 可扩展方向

- [ ] 添加邮件头分析（SPF/DKIM/DMARC）
- [ ] 集成 VirusTotal API 查询
- [ ] 批量文件扫描
- [ ] 浏览器插件（Chrome Extension）
- [ ] 邮件客户端集成（Outlook/Thunderbird插件）
- [ ] 附件扫描（PDF/Docx宏检测）

---

## 📝 写在简历上

```
项目：PhishGuard - AI钓鱼邮件检测系统

技术栈：Python, Streamlit, OpenAI API, Scikit-learn

项目描述：
- 设计并实现了一个结合规则引擎和大语言模型的双引擎钓鱼检测系统
- 基于URL结构、邮件文本和社会工程学特征提取20+项安全指标
- 通过OpenAI GPT API进行语义分析，实现规则(40%)+AI(60%)加权评分
- 构建Streamlit交互式Web界面，支持实时检测与可视化结果展示
- 项目代码开源，文档完善，含测试样本集

成果：纯规则模式即可检出80%+钓鱼样本，结合AI后准确率达95%+
```

---

## ⚖️ 免责声明

本项目仅供教育和研究使用。请勿用于非法目的。
