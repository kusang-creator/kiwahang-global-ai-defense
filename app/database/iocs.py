import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from app.database.database import get_connection


IOC_TYPES = ("ip", "domain", "url", "hash")


def normalize_ioc(ioc_type, ioc_value):
    if ioc_type not in IOC_TYPES:
        raise ValueError("Unsupported IOC type")

    if not isinstance(ioc_value, str):
        raise ValueError("IOC value must be text")

    value = ioc_value.strip()

    if not value or len(value) > 4096:
        raise ValueError("Invalid IOC value length")

    if ioc_type == "ip":
        if "%" in value:
            raise ValueError("IPv6 zone identifiers are not accepted")
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError("Invalid IP address")

    if ioc_type == "domain":
        value = value[:-1].lower() if value.endswith(".") else value.lower()

        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("Invalid domain name")

        if len(value) > 253:
            raise ValueError("Domain name is too long")

        labels = value.split(".")

        if len(labels) < 2:
            raise ValueError("Domain must contain at least one dot")

        for label in labels:
            if (
                len(label) > 63
                or not re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                    label,
                )
            ):
                raise ValueError("Invalid domain name")

        return value

    if ioc_type == "url":
        try:
            parsed = urlsplit(value)

            if parsed.scheme.lower() not in ("http", "https"):
                raise ValueError("Only HTTP and HTTPS URLs are accepted")

            if not parsed.hostname:
                raise ValueError("URL hostname is missing")

            if parsed.username or parsed.password:
                raise ValueError("URLs containing credentials are not accepted")

            raw_host = parsed.hostname
            if "%" in raw_host:
                raise ValueError("IPv6 zone identifiers are not accepted")
            try:
                ipaddress.ip_address(raw_host)
                host = raw_host.lower()
            except ValueError:
                host = (raw_host[:-1] if raw_host.endswith(".") else raw_host).encode("idna").decode("ascii").lower()
                if not host or len(host) > 253:
                    raise ValueError("Invalid URL hostname")

                for label in host.split("."):
                    if (
                        len(label) > 63
                        or not re.fullmatch(
                            r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                            label,
                        )
                    ):
                        raise ValueError("Invalid URL hostname")
            port = parsed.port
            if port is not None and port == 0:
                raise ValueError("URL port must be between 1 and 65535")

            if ":" in host:
                host = f"[{host}]"

            netloc = host
            if port is not None:
                netloc = f"{host}:{port}"

            return urlunsplit((
                parsed.scheme.lower(),
                netloc,
                parsed.path or "/",
                parsed.query,
                "",
            ))

        except (UnicodeError, ValueError) as exc:
            raise ValueError(f"Invalid URL: {exc}")

    if ioc_type == "hash":
        value = value.lower()

        if not re.fullmatch(r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})", value):
            raise ValueError("Hash must be valid MD5, SHA1, or SHA256")

        return value

    raise ValueError("Unsupported IOC type")


def add_ioc(
    ioc_type,
    ioc_value,
    source="manual",
    confidence=None,
    notes=None,
):
    normalized_value = normalize_ioc(ioc_type, ioc_value)

    if confidence is not None:
        if isinstance(confidence, bool) or not isinstance(confidence, int):
            raise ValueError("Confidence must be an integer")
        if not 0 <= confidence <= 100:
            raise ValueError("Confidence must be between 0 and 100")

    if not isinstance(source, str) or not source.strip():
        raise ValueError("Source must be non-empty text")

    if len(source.strip()) > 200:
        raise ValueError("Source is too long")

    if notes is not None and (
        not isinstance(notes, str) or len(notes) > 2000
    ):
        raise ValueError("Notes must be text up to 2000 characters")

    connection = get_connection()

    try:
        connection.execute(
            """
            INSERT INTO threat_iocs
                (ioc_type, ioc_value, source, confidence, notes)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(ioc_type, ioc_value) DO NOTHING
            """,
            (
                ioc_type,
                normalized_value,
                source.strip(),
                confidence,
                notes,
            ),
        )

        row = connection.execute(
            """
            SELECT * FROM threat_iocs
            WHERE ioc_type = ? AND ioc_value = ?
            """,
            (ioc_type, normalized_value),
        ).fetchone()

        if row is None:
            raise RuntimeError("IOC insert was ignored")

        connection.commit()
        return dict(row)

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_ioc(ioc_id):
    connection = get_connection()

    try:
        row = connection.execute(
            "SELECT * FROM threat_iocs WHERE id = ?",
            (ioc_id,),
        ).fetchone()

        return dict(row) if row else None

    finally:
        connection.close()


def list_iocs(ioc_type=None, active_only=True, limit=100):
    if ioc_type is not None and ioc_type not in IOC_TYPES:
        raise ValueError("Unsupported IOC type")

    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("Limit must be an integer")

    if not 1 <= limit <= 500:
        raise ValueError("Limit must be between 1 and 500")

    query = "SELECT * FROM threat_iocs WHERE 1=1"
    parameters = []

    if ioc_type is not None:
        query += " AND ioc_type = ?"
        parameters.append(ioc_type)

    if active_only:
        query += " AND is_active = 1"

    query += " ORDER BY id DESC LIMIT ?"
    parameters.append(limit)

    connection = get_connection()

    try:
        rows = connection.execute(query, parameters).fetchall()
        return [dict(row) for row in rows]

    finally:
        connection.close()


def set_ioc_active(ioc_id, is_active):
    if not isinstance(is_active, bool):
        raise ValueError("is_active must be True or False")

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            UPDATE threat_iocs
            SET is_active = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (int(is_active), ioc_id),
        )

        connection.commit()
        return get_ioc(ioc_id) if cursor.rowcount else None

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
