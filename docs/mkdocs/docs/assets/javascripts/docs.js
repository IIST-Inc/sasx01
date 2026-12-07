/* Copyright (c) 2026 IIST Inc. All rights reserved. */
(() => {
  // Apply the actual toolkit components to MkDocs-generated markup on every page.
  document.body.classList.add('iist-root');
  document.querySelector('.wy-nav-top')?.classList.add('iist-appbar');
  document.querySelectorAll('.wy-menu-vertical a').forEach(link => link.classList.add('iist-nav-link'));
  document.querySelectorAll('input[type="text"], input[type="search"]').forEach(input => input.classList.add('iist-input'));
  document.querySelectorAll('.rst-footer-buttons .btn').forEach(button => {
    button.classList.remove('btn', 'btn-neutral');
    button.classList.add('iist-button', 'iist-button--secondary');
  });
  document.querySelectorAll('.rst-content blockquote, .rst-content .admonition').forEach(notice => notice.classList.add('iist-notice'));
  document.querySelectorAll('.admonition.warning, .admonition.caution').forEach(notice => notice.classList.add('iist-notice--warning'));
  document.querySelectorAll('.admonition.danger, .admonition.error').forEach(notice => notice.classList.add('iist-notice--danger'));
  document.querySelectorAll('.admonition.success').forEach(notice => notice.classList.add('iist-notice--success'));
  document.querySelectorAll('.rst-content pre').forEach(block => block.classList.add('iist-surface', 'iist-surface--inset'));
  const links = document.querySelectorAll('.wy-menu-vertical a.iist-nav-link');
  const updateCurrent = () => links.forEach(link => {
    if (link.classList.contains('current')) link.setAttribute('aria-current', link.hash ? 'location' : 'page');
    else link.removeAttribute('aria-current');
  });
  const menu = document.querySelector('.wy-menu-vertical');
  if (menu) new MutationObserver(updateCurrent).observe(menu, {subtree: true, attributes: true, attributeFilter: ['class']});
  updateCurrent();

  // Keep the original table and its column associations for assistive technology.
  // Small-screen labels are visual duplicates, not extra spoken content.
  document.querySelectorAll('.rst-content table').forEach((table) => {
    // Own the wrapper here so the theme does not reapply its narrow table styles.
    table.classList.remove('docutils');
    table.classList.add('iist-table');
    const wrapper = document.createElement('div');
    wrapper.className = 'iist-table-scroll';
    table.before(wrapper);
    wrapper.append(table);
    const headers = [...table.querySelectorAll('thead th')];
    if (!headers.length) return;
    const commands = headers[0].textContent.trim() === 'Command';
    table.classList.add('responsive-table');
    if (commands) table.classList.add('command-table');
    table.style.setProperty('--table-fields', String(Math.max(1, headers.length - 1)));
    table.setAttribute('role', 'table');
    table.querySelectorAll('thead, tbody').forEach(group => group.setAttribute('role', 'rowgroup'));
    table.querySelectorAll('tr').forEach(row => row.setAttribute('role', 'row'));
    headers.forEach(header => { header.scope = 'col'; header.setAttribute('role', 'columnheader'); });
    table.querySelectorAll('tbody tr').forEach(row => {
      [...row.cells].forEach((cell, index) => {
        cell.setAttribute('role', 'cell');
        const label = document.createElement('span');
        label.className = 'table-field-label';
        label.setAttribute('aria-hidden', 'true');
        label.textContent = headers[index]?.textContent || '';
        cell.prepend(label);
      });
      if (commands) row.cells[0].querySelectorAll('code').forEach(code => {
        const tokens = code.textContent.split(/(\s+)/).map(part => {
          if (/^\s*$/.test(part)) return document.createTextNode(part);
          const token = document.createElement('span');
          token.className = 'command-token';
          token.textContent = part;
          return token;
        });
        code.replaceChildren(...tokens);
      });
    });
  });

  const navigation = document.querySelector('.wy-nav-side');
  const button = document.querySelector('.docs-menu-toggle');
  if (!navigation || !button) return;
  navigation.id = 'docs-navigation';
  const close = () => {
    navigation.classList.remove('shift');
    button.setAttribute('aria-expanded', 'false');
    button.setAttribute('aria-label', 'Open navigation');
  };
  button.addEventListener('click', () => {
    const open = navigation.classList.toggle('shift');
    button.setAttribute('aria-expanded', String(open));
    button.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
  });
  navigation.querySelectorAll('a').forEach(link => link.addEventListener('click', close));
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && navigation.classList.contains('shift')) { close(); button.focus(); }
  });
  document.addEventListener('click', event => {
    if (!navigation.contains(event.target) && !button.contains(event.target)) close();
  });
  window.matchMedia('(max-width: 1100px)').addEventListener('change', close);
})();
