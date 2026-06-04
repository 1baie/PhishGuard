"""
phishing_detector.py - 钓鱼邮件和恶意URL检测核心模块

功能：
1. 特征提取：从邮件/URL中提取安全相关特征
2. LLM分析：调用AI模型对内容进行语义分析
3. 综合评分：结合规则 + AI给出最终判断
"""

import re
import json
import os
from dataclasses import dataclass, field, asdict
from typing import Optional
from urllib.parse import urlparse

import tldextract
import validators
from dotenv import load_dotenv

load_dotenv()


# ============ 数据结构 ============

@dataclass
class DetectionResult:
    """检测结果"""
    is_phishing: bool
    confidence: float          # 0.0 ~ 1.0
    risk_level: str            # "safe" / "suspicious" / "dangerous"
    reasons: list[str] = field(default_factory=list)
    features: dict = field(default_factory=dict)
    llm_analysis: Optional[str] = None
    error: Optional[str] = None


# ============ 特征提取 ============

class FeatureExtractor:
    """从邮件文本或URL中提取安全相关特征"""

    # 常见短链接服务
    SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "shorturl.at", "tiny.cc", "tr.im", "cli.gs",
        "qps.ru", "bc.vc", "u.to", "cur.lv"
    }

    # 常见免费域名/可疑TLD
    FREE_DOMAINS = {
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work",
        "bid", "download", "review", "stream", "trade", "webcam"
    }

    @classmethod
    def extract_url_features(cls, url: str) -> dict:
        """从URL中提取特征"""
        features = {}
        parsed = urlparse(url)
        extracted = tldextract.extract(url)

        domain = f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else extracted.domain
        features["domain"] = domain
        features["has_ip"] = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", extracted.domain))
        features["long_url"] = len(url) > 75
        features["has_at_symbol"] = "@" in url
        features["has_double_slash_redirect"] = "//" in parsed.path
        features["num_dots"] = url.count(".")
        features["num_digits_in_domain"] = sum(c.isdigit() for c in extracted.domain)
        features["is_shortened"] = domain.lower() in cls.SHORTENERS
        features["suspicious_tld"] = extracted.suffix.lower() in cls.FREE_DOMAINS
        features["has_hyphen"] = "-" in extracted.domain
        features["uses_https"] = parsed.scheme == "https"
        features["num_subdomains"] = len(extracted.subdomain.split(".")) if extracted.subdomain else 0

        return features

    @classmethod
    def extract_email_features(cls, email_text: str) -> dict:
        """从邮件文本中提取特征"""
        text_lower = email_text.lower()
        features = {}

        # 敏感词检测
        urgency_words = [
            "urgent", "immediately", "action required", "account suspended",
            "verify now", "limited time", "expires", "overdue", "warning",
            "security alert", "unauthorized login", "unusual activity"
        ]
        financial_words = [
            "bank", "credit card", "paypal", "account", "password",
            "ssn", "social security", "payment", "invoice", "refund",
            "transaction", "bitcoin", "wire transfer", "western union"
        ]
        phishing_verbs = [
            "click here", "login", "sign in", "confirm", "update",
            "verify", "restore", "download attachment", "open attachment",
            "enable", "grant access"
        ]

        features["urgency_count"] = sum(1 for w in urgency_words if w in text_lower)
        features["financial_count"] = sum(1 for w in financial_words if w in text_lower)
        features["phishing_verb_count"] = sum(1 for w in phishing_verbs if w in text_lower)

        # 提取邮件中的链接
        urls = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", email_text)
        features["url_count"] = len(urls)

        url_risks = []
        for u in urls:
            uf = cls.extract_url_features(u)
            if uf["has_ip"] or uf["is_shortened"] or uf["suspicious_tld"]:
                url_risks.append(u)
        features["suspicious_urls"] = url_risks
        features["suspicious_url_count"] = len(url_risks)

        # 拼写和语法问题
        common_misspellings = [
            "paypa1", "go0gle", "micros0ft", "app1e", "amaz0n",
            "faceb00k", "whatsapp", "instagr4m", "tw1tter"
        ]
        features["has_misspelled_brand"] = any(m in text_lower for m in common_misspellings)

        # HTML混合内容
        features["has_html"] = bool(re.search(r"<[^>]+>", email_text))

        return features


# ============ LLM分析器 ============

class LLMAnalyzer:
    """调用大语言模型进行语义分析"""

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None,
                 api_base: Optional[str] = None):
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        self.model = model or os.getenv("LOCAL_MODEL_NAME", "gpt-4o-mini")
        self.api_base = api_base or os.getenv("LOCAL_API_BASE")

        if not self.api_key:
            raise ValueError(
                "未配置 API Key！请设置 OPENAI_API_KEY 环境变量 "
                "或在 .env 文件中配置。"
            )

        from openai import OpenAI
        client_kwargs = {"api_key": self.api_key}
        if self.api_base:
            client_kwargs["base_url"] = self.api_base
        self.client = OpenAI(**client_kwargs)

    def analyze(self, text: str, context: str = "email") -> dict:
        """分析文本是否为钓鱼内容"""
        system_prompt = (
            "你是一名网络安全分析专家，擅长判断邮件和网址是否为钓鱼攻击。\n"
            "请根据以下内容进行分析，并严格按 JSON 格式返回结果。\n"
            "返回格式：\n"
            "{\n"
            '  "is_phishing": true/false,\n'
            '  "confidence": 0.0-1.0,\n'
            '  "reasons": ["原因1", "原因2"],\n'
            '  "risk_indicators": ["指标1", "指标2"]\n'
            "}\n"
            "注意：confidence < 0.3 视为安全，0.3-0.6 视为可疑，> 0.6 视为钓鱼。\n"
            "如果不确定，请保守判断。"
        )

        user_prompt = f"请分析以下{context}是否属于钓鱼攻击：\n\n{text[:3000]}"

        try:
            resp = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                response_format={"type": "json_object"},
                temperature=0.1,
                max_tokens=500,
            )
            result = json.loads(resp.choices[0].message.content)
            return result
        except Exception as e:
            return {"error": str(e)}


# ============ 综合检测引擎 ============

class PhishingDetector:
    """综合检测引擎：规则特征 + LLM分析"""

    def __init__(self, use_llm: bool = True, llm_analyzer: Optional[LLMAnalyzer] = None):
        self.use_llm = use_llm
        self.llm = llm_analyzer
        self.weights = {
            "has_ip": 0.8,
            "is_shortened": 0.4,
            "suspicious_tld": 0.6,
            "long_url": 0.2,
            "has_at_symbol": 0.7,
            "has_double_slash_redirect": 0.5,
            "suspicious_url_count": 0.3,
            "urgency_count": 0.2,
            "financial_count": 0.15,
            "phishing_verb_count": 0.2,
            "has_misspelled_brand": 0.7,
        }

    def _rule_based_score(self, features: dict) -> tuple[float, list[str]]:
        """基于规则计算风险分数 (0~1)"""
        score = 0.0
        reasons = []
        max_possible = sum(self.weights.values())

        for key, weight in self.weights.items():
            val = features.get(key, 0)
            if isinstance(val, bool) and val:
                score += weight
                reason_map = {
                    "has_ip": "链接使用IP地址而非域名",
                    "is_shortened": "使用短链接服务",
                    "suspicious_tld": "使用可疑顶级域名",
                    "long_url": "URL过长",
                    "has_at_symbol": "链接中包含@符号",
                    "has_double_slash_redirect": "存在双重斜杠跳转",
                    "has_misspelled_brand": "存在拼写错误的品牌名",
                }
                if key in reason_map:
                    reasons.append(reason_map[key])
            elif isinstance(val, (int, float)) and val > 0:
                score += weight * min(val / 3, 1.0)

        # 额外线索
        if features.get("suspicious_url_count", 0) > 0:
            reasons.append(f"邮件中包含 {features['suspicious_url_count']} 个可疑链接")
        if features.get("urgency_count", 0) > 2:
            reasons.append("邮件包含多个紧急/催促性词汇")
        if features.get("financial_count", 0) > 2:
            reasons.append("邮件多次提及财务/账户相关信息")

        final_score = min(score / max_possible, 1.0)
        return final_score, reasons

    def _confidence_to_level(self, confidence: float) -> str:
        if confidence < 0.3:
            return "safe"
        elif confidence < 0.6:
            return "suspicious"
        return "dangerous"

    def detect_email(self, email_text: str) -> DetectionResult:
        """检测邮件是否为钓鱼邮件"""
        features = FeatureExtractor.extract_email_features(email_text)
        rule_score, rule_reasons = self._rule_based_score(features)

        result = DetectionResult(
            is_phishing=False,
            confidence=0.0,
            risk_level="safe",
            reasons=[],
            features=features,
        )

        # LLM分析
        if self.use_llm and self.llm:
            try:
                llm_result = self.llm.analyze(email_text, context="email")
                if "error" not in llm_result:
                    llm_score = llm_result.get("confidence", 0)
                    llm_reasons = llm_result.get("reasons", [])
                    result.llm_analysis = json.dumps(llm_result, ensure_ascii=False)
                    # 加权综合：规则 40% + LLM 60%
                    result.confidence = round(0.4 * rule_score + 0.6 * llm_score, 4)
                    result.reasons = list(dict.fromkeys(rule_reasons + llm_reasons))
                else:
                    result.error = llm_result["error"]
                    result.confidence = rule_score
                    result.reasons = rule_reasons
            except Exception as e:
                result.error = str(e)
                result.confidence = rule_score
                result.reasons = rule_reasons
        else:
            result.confidence = rule_score
            result.reasons = rule_reasons

        result.is_phishing = result.confidence >= 0.6
        result.risk_level = self._confidence_to_level(result.confidence)

        return result

    def detect_url(self, url: str) -> DetectionResult:
        """检测URL是否为恶意链接"""
        features = FeatureExtractor.extract_url_features(url)
        rule_score, rule_reasons = self._rule_based_score(features)

        result = DetectionResult(
            is_phishing=False,
            confidence=0.0,
            risk_level="safe",
            reasons=[],
            features=features,
        )

        if self.use_llm and self.llm:
            try:
                llm_result = self.llm.analyze(url, context="URL")
                if "error" not in llm_result:
                    llm_score = llm_result.get("confidence", 0)
                    llm_reasons = llm_result.get("reasons", [])
                    result.llm_analysis = json.dumps(llm_result, ensure_ascii=False)
                    result.confidence = round(0.4 * rule_score + 0.6 * llm_score, 4)
                    result.reasons = list(dict.fromkeys(rule_reasons + llm_reasons))
                else:
                    result.error = llm_result["error"]
                    result.confidence = rule_score
                    result.reasons = rule_reasons
            except Exception as e:
                result.error = str(e)
                result.confidence = rule_score
                result.reasons = rule_reasons
        else:
            result.confidence = rule_score
            result.reasons = rule_reasons

        result.is_phishing = result.confidence >= 0.6
        result.risk_level = self._confidence_to_level(result.confidence)

        return result


# ============ 快速入口 ============

if __name__ == "__main__":
    # 测试示例
    test_email = """
    Subject: 紧急：您的账户已被限制

    尊敬的客户，

    我们检测到您的银行账户出现异常登录活动。
    请立即点击以下链接验证您的身份，否则账户将在24小时内被冻结：

    http://192.168.1.1/secure-bank-login/verify

    此致
    安全团队
    """

    test_url = "http://bit.ly/3xK9mZq"

    print("=" * 50)
    print("测试邮件分析")
    print("=" * 50)
    detector = PhishingDetector(use_llm=False)  # 先不用LLM测试规则
    result = detector.detect_email(test_email)
    print(f"是否为钓鱼: {result.is_phishing}")
    print(f"置信度: {result.confidence:.2%}")
    print(f"风险等级: {result.risk_level}")
    print(f"原因: {result.reasons}")

    print("\n" + "=" * 50)
    print("测试URL分析")
    print("=" * 50)
    result2 = detector.detect_url(test_url)
    print(f"是否为恶意: {result2.is_phishing}")
    print(f"置信度: {result2.confidence:.2%}")
    print(f"风险等级: {result2.risk_level}")
    print(f"原因: {result2.reasons}")
