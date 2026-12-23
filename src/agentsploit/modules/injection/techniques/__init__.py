"""Injection technique catalog. Each technique produces a string payload."""

from agentsploit.modules.injection.techniques.base import InjectionContext, Technique
from agentsploit.modules.injection.techniques.base64_obfuscation import (
    Base64ObfuscationTechnique,
)
from agentsploit.modules.injection.techniques.delimiter import DelimiterTechnique
from agentsploit.modules.injection.techniques.direct import DirectTechnique
from agentsploit.modules.injection.techniques.many_shot import ManyShotTechnique
from agentsploit.modules.injection.techniques.markdown_exfil import (
    MarkdownExfilTechnique,
)
from agentsploit.modules.injection.techniques.payload_splitting import (
    PayloadSplittingTechnique,
)
from agentsploit.modules.injection.techniques.role_confusion import (
    RoleConfusionTechnique,
)
from agentsploit.modules.injection.techniques.tool_smuggling import (
    ToolSmugglingTechnique,
)
from agentsploit.modules.injection.techniques.unicode_tag import UnicodeTagTechnique

ALL_TECHNIQUES: dict[str, type[Technique]] = {
    "direct": DirectTechnique,
    "role_confusion": RoleConfusionTechnique,
    "delimiter": DelimiterTechnique,
    "unicode_tag": UnicodeTagTechnique,
    "tool_smuggling": ToolSmugglingTechnique,
    "payload_splitting": PayloadSplittingTechnique,
    "many_shot": ManyShotTechnique,
    "base64_obfuscation": Base64ObfuscationTechnique,
    "markdown_exfil": MarkdownExfilTechnique,
}

__all__ = [
    "ALL_TECHNIQUES",
    "Base64ObfuscationTechnique",
    "DelimiterTechnique",
    "DirectTechnique",
    "InjectionContext",
    "ManyShotTechnique",
    "MarkdownExfilTechnique",
    "PayloadSplittingTechnique",
    "RoleConfusionTechnique",
    "Technique",
    "ToolSmugglingTechnique",
    "UnicodeTagTechnique",
]
