"""
YARA Rule Management - Wrapper for YARA pattern matching.
Handles compilation, caching, and efficient matching of binary/payload patterns.
"""
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False
    logger.warning("yara-python not installed; YARA support disabled")


class YaraRuleCache:
    """LRU cache for compiled YARA rules (thread-safe)."""

    def __init__(self, max_size: int = 100):
        self.max_size = max_size
        self.cache: Dict[str, tuple] = {}  # rule_name -> (compiled_rule, mtime)
        self.access_order: List[str] = []
        self._lock = threading.RLock()

    def get(self, rule_name: str, file_path: str) -> Optional:
        """
        Get compiled rule from cache, recompiling if file changed.

        Args:
            rule_name: Name of the rule
            file_path: Path to YARA file

        Returns:
            Compiled YARA rule or None
        """
        if not YARA_AVAILABLE:
            return None

        try:
            if os.path.exists(file_path):
                current_mtime = os.path.getmtime(file_path)

                with self._lock:
                    if rule_name in self.cache:
                        compiled_rule, cached_mtime = self.cache[rule_name]
                        if current_mtime == cached_mtime:
                            # File unchanged, return cached
                            if rule_name in self.access_order:
                                self.access_order.remove(rule_name)
                            self.access_order.append(rule_name)
                            return compiled_rule

                # Compile outside the lock to avoid blocking other threads
                compiled_rule = yara.compile(filepath=file_path)

                with self._lock:
                    self.cache[rule_name] = (compiled_rule, current_mtime)
                    if rule_name in self.access_order:
                        self.access_order.remove(rule_name)
                    self.access_order.append(rule_name)

                    # Evict LRU if over limit
                    while len(self.cache) > self.max_size:
                        lru_rule = self.access_order.pop(0)
                        self.cache.pop(lru_rule, None)
                        logger.debug(f"Evicted {lru_rule} from YARA cache")

                logger.info(f"Compiled YARA rule: {rule_name}")
                return compiled_rule
        except Exception as e:
            logger.error(f"Failed to compile YARA rule {rule_name}: {e}")

        return None

    def put(self, rule_name: str, compiled_rule) -> None:
        """Store compiled rule in cache."""
        with self._lock:
            while len(self.cache) >= self.max_size:
                lru_rule = self.access_order.pop(0)
                self.cache.pop(lru_rule, None)

            self.cache[rule_name] = (compiled_rule, None)
            if rule_name in self.access_order:
                self.access_order.remove(rule_name)
            self.access_order.append(rule_name)

    def evict(self, rule_name: str) -> None:
        """Remove a single rule from the cache."""
        with self._lock:
            self.cache.pop(rule_name, None)
            if rule_name in self.access_order:
                self.access_order.remove(rule_name)


class YaraRuleManager:
    """Manages YARA rule loading, compilation, and matching (thread-safe)."""

    def __init__(self, cache_size: int = 100):
        self.cache = YaraRuleCache(max_size=cache_size)
        self.rules_by_name: Dict[str, dict] = {}
        self._lock = threading.RLock()

    def load_yara_file(self, file_path: str, rule_name: str = None) -> bool:
        """
        Load and compile a YARA file.

        Args:
            file_path: Path to .yar file
            rule_name: Optional name for caching

        Returns:
            True if successful, False otherwise
        """
        if not YARA_AVAILABLE:
            logger.warning("YARA not available; cannot load rules")
            return False

        if rule_name is None:
            rule_name = os.path.basename(file_path).replace('.yar', '')

        try:
            if not os.path.exists(file_path):
                logger.error(f"YARA file not found: {file_path}")
                return False

            compiled_rule = yara.compile(filepath=file_path)
            self.cache.put(rule_name, compiled_rule)
            with self._lock:
                self.rules_by_name[rule_name] = {
                    'file_path': file_path,
                    'loaded_at': datetime.now(timezone.utc).isoformat(),
                    'enabled': True
                }

            logger.info(f"Loaded YARA rule file: {file_path}")
            return True

        except Exception as e:
            logger.error(f"Failed to load YARA file {file_path}: {e}")
            return False

    def compile_rules_from_string(self, rule_text: str, rule_name: str = "inline_rule") -> bool:
        """
        Compile YARA rules from string content.

        Args:
            rule_text: YARA rule syntax as string
            rule_name: Name for the rule

        Returns:
            True if successful
        """
        if not YARA_AVAILABLE:
            return False

        try:
            compiled_rule = yara.compile(source=rule_text)
            self.cache.put(rule_name, compiled_rule)
            with self._lock:
                self.rules_by_name[rule_name] = {
                    'inline': True,
                    'loaded_at': datetime.now(timezone.utc).isoformat(),
                    'enabled': True
                }

            logger.info(f"Compiled YARA rule: {rule_name}")
            return True

        except Exception as e:
            logger.error(f"Failed to compile YARA rule {rule_name}: {e}")
            return False

    def match_payload(self, payload: bytes, rule_names: List[str] = None) -> List[Dict]:
        """
        Match payload against loaded YARA rules.

        Args:
            payload: Raw bytes to match
            rule_names: Optional list of specific rules to check (None = all)

        Returns:
            List of matched rules with details
        """
        if not YARA_AVAILABLE:
            return []

        if isinstance(payload, str):
            payload = payload.encode()

        matches = []

        with self._lock:
            rules_snapshot = {
                name: dict(info)
                for name, info in self.rules_by_name.items()
                if (rule_names is None or name in rule_names)
            }

        for rule_name, rule_info in rules_snapshot.items():
            if not rule_info.get('enabled', False):
                continue

            # Reconstruct file path for cache lookup
            file_path = rule_info.get('file_path')

            try:
                if file_path:
                    compiled_rule = self.cache.get(rule_name, file_path)
                else:
                    # Inline rule - retrieve from cache (thread-safe via cache's lock)
                    with self.cache._lock:
                        cached = self.cache.cache.get(rule_name)
                    compiled_rule = cached[0] if cached else None

                if compiled_rule:
                    rule_matches = compiled_rule.match(data=payload)
                    if rule_matches:
                        for match in rule_matches:
                            matches.append({
                                'rule_name': rule_name,
                                'match_name': match.rule,
                                'tags': match.tags,
                                'strings': [(s[0], s[1], s[2]) for s in match.strings]
                            })

            except Exception as e:
                logger.debug(f"YARA match error for {rule_name}: {e}")

        return matches

    def enable_rule(self, rule_name: str) -> bool:
        """Enable a rule for matching."""
        with self._lock:
            if rule_name in self.rules_by_name:
                self.rules_by_name[rule_name]['enabled'] = True
                return True
        return False

    def disable_rule(self, rule_name: str) -> bool:
        """Disable a rule for matching."""
        with self._lock:
            if rule_name in self.rules_by_name:
                self.rules_by_name[rule_name]['enabled'] = False
                return True
        return False

    def remove_rule(self, rule_name: str) -> bool:
        """Remove a rule completely."""
        with self._lock:
            if rule_name in self.rules_by_name:
                del self.rules_by_name[rule_name]
        self.cache.evict(rule_name)  # cache has its own lock
        return True

    def get_stats(self) -> Dict:
        """Get YARA manager statistics."""
        with self._lock:
            total = len(self.rules_by_name)
            enabled = sum(1 for r in self.rules_by_name.values() if r.get('enabled', False))
        with self.cache._lock:
            cached = len(self.cache.cache)
        return {
            'total_rules': total,
            'enabled_rules': enabled,
            'cached_rules': cached,
            'cache_size': self.cache.max_size,
            'available': YARA_AVAILABLE
        }

    def list_rules(self) -> List[Dict]:
        """Get list of all loaded rules."""
        with self._lock:
            snapshot = list(self.rules_by_name.items())
        return [
            {
                'name': name,
                'enabled': info.get('enabled', False),
                'inline': info.get('inline', False),
                'loaded_at': info.get('loaded_at')
            }
            for name, info in snapshot
        ]
