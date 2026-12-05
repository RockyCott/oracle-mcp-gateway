"""Conservative Oracle lexical pass that runs before any SQL parsing.

SQLGlot and Oracle disagree on details such as nested comments. Removing
comments with Oracle's own rules, and rejecting alternative quoting, guarantees
that the text which is validated is exactly the text which is executed.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from oracle_mcp.domain.errors import ValidationError


class TokenKind(StrEnum):
    WORD = "word"
    QUOTED = "quoted"
    STRING = "string"
    NUMBER = "number"
    SYMBOL = "symbol"


@dataclass(frozen=True, slots=True)
class Token:
    kind: TokenKind
    text: str

    @property
    def is_identifier(self) -> bool:
        return self.kind in {TokenKind.WORD, TokenKind.QUOTED}

    @property
    def name(self) -> str:
        """Oracle dictionary spelling: quoted names keep case, others fold up."""
        return self.text if self.kind is TokenKind.QUOTED else self.text.upper()


_ALLOWED_CONTROL = {"\n", "\r", "\t", " "}


def strip_comments(sql: str) -> str:
    """Remove comments and hints using Oracle (non-nested) comment rules."""
    if any(ord(char) < 32 and char not in _ALLOWED_CONTROL for char in sql):
        raise ValidationError("SQL contains control characters.")
    output: list[str] = []
    index = 0
    length = len(sql)
    while index < length:
        char = sql[index]
        pair = sql[index : index + 2]
        if pair == "--":
            end = sql.find("\n", index)
            index = length if end < 0 else end
            output.append(" ")
            continue
        if pair == "/*":
            end = sql.find("*/", index + 2)
            if end < 0:
                raise ValidationError("SQL contains an unterminated comment.")
            index = end + 2
            output.append(" ")
            continue
        if char in {"'", '"'}:
            end = _closing_quote(sql, index, char)
            output.append(sql[index : end + 1])
            index = end + 1
            continue
        output.append(char)
        index += 1
    return "".join(output).strip()


def tokenize(sql: str) -> list[Token]:
    """Tokenize comment-free SQL; the caller must use :func:`strip_comments` first."""
    tokens: list[Token] = []
    index = 0
    length = len(sql)
    while index < length:
        char = sql[index]
        if char.isspace():
            index += 1
            continue
        if char == "'":
            if tokens and tokens[-1].text.upper() in {"Q", "NQ"} and sql[index - 1] in "qQ":
                raise ValidationError("Alternative quoting (q'...') is not supported.")
            end = _closing_quote(sql, index, char)
            tokens.append(Token(TokenKind.STRING, sql[index + 1 : end].replace("''", "'")))
            index = end + 1
            continue
        if char == '"':
            end = _closing_quote(sql, index, char)
            tokens.append(Token(TokenKind.QUOTED, sql[index + 1 : end]))
            index = end + 1
            continue
        if char.isalpha() or char == "_":
            end = index + 1
            while end < length and (sql[end].isalnum() or sql[end] in "_$#"):
                end += 1
            tokens.append(Token(TokenKind.WORD, sql[index:end]))
            index = end
            continue
        if char.isdigit():
            end = index + 1
            while end < length and (sql[end].isdigit() or sql[end] == "."):
                end += 1
            tokens.append(Token(TokenKind.NUMBER, sql[index:end]))
            index = end
            continue
        tokens.append(Token(TokenKind.SYMBOL, char))
        index += 1
    return tokens


def _closing_quote(sql: str, start: int, quote: str) -> int:
    index = start + 1
    while index < len(sql):
        if sql[index] == quote:
            if sql[index + 1 : index + 2] == quote:
                index += 2
                continue
            return index
        index += 1
    raise ValidationError("SQL contains an unterminated quoted value.")
