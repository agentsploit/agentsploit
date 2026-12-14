"""Cross-server composition analysis.

The MCP scanner looks at one server at a time. Some risks only exist in the
*combination* an agent is handed - two servers exposing the same tool name
(cross-server shadowing), or the lethal-trifecta legs split across servers so no
single server looks dangerous on its own. This module enumerates several
servers and runs the relational checks the single-server scan cannot.
"""
