"""Resolve the controller's local inventory selection using native static parsers."""

DOCUMENTATION = '''
name: controller_inventory_selector
plugin_type: inventory
short_description: Follow the controller inventory manager's persistent selection
description:
  - Select Classic INI by default or follow the explicitly enabled local selector.
  - Validate managed inventory before delegating to the native YAML parser.
options:
  plugin:
    description: Name of the inventory plugin.
    required: true
    choices: [controller_inventory_selector]
'''

from pathlib import Path
import sys

from ansible.errors import AnsibleParserError
from ansible.plugins.inventory import BaseInventoryPlugin
from ansible.plugins.loader import inventory_loader

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import inventory_manager as manager


class InventoryModule(BaseInventoryPlugin):
    NAME = 'controller_inventory_selector'

    def verify_file(self, path):
        return Path(path).name == 'controller_inventory.yml' and super().verify_file(path)

    def parse(self, inventory, loader, path, cache=True):
        super().parse(inventory, loader, path, cache=cache)
        self._read_config_data(path)
        m = manager.Manager(Path(path).parent)
        try:
            if m.state.exists() or m.state.is_symlink():
                with manager.inventory_lock(m.directory, shared=True):
                    self._parse_selected(m, inventory, loader, cache)
            else:
                self._parse_selected(m, inventory, loader, cache)
        except Exception:
            # Never include parser output, decrypted variables or credentials in
            # this error. The .yml descriptor cannot be parsed as static inventory.
            raise AnsibleParserError(
                'Controller inventory selection failed. Open Inventory Tools to validate '
                'the selected inventory and review its local state; no Classic fallback.'
            ) from None

    def _parse_selected(self, m, inventory, loader, cache):
        settings = m.default_selection()
        selected = m.active_path(vault_file=settings['vault_password_file']) if settings else m.legacy
        # A fresh checkout with no private Classic inventory remains usable for
        # syntax checks and explicit local installation/recovery commands.
        if not settings and not selected.exists() and not selected.is_symlink():
            self.display.warning('Classic inventory is not configured. No remote hosts loaded.')
            return
        if not selected.is_file():
            raise AnsibleParserError('Selected inventory is missing.')
        parser = inventory_loader.get('yaml' if selected == m.managed else 'ini')
        # Delegate parsing (not an effective-inventory JSON export) so Ansible
        # keeps its normal native group precedence, variable trust and source paths.
        previous_source = inventory.current_source
        inventory.current_source = str(selected)
        if hasattr(inventory, '_target_plugin'):
            # ansible-core 2.19+ wraps InventoryData, as in its auto plugin.
            inventory._target_plugin = parser
        try:
            parser.parse(inventory, loader, str(selected), cache=cache)
        finally:
            inventory.current_source = previous_source
