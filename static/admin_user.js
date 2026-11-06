/* Hermes admin user switcher (SSO per-user isolation).
 *
 * Visible to admins ONLY (session flag `admin` from /api/auth/status):
 *   - a titlebar "user" switcher dropdown (GET /api/admin/users), and
 *   - a "Viewing as <user>" banner when the active profile differs from the
 *     admin's own bound profile (i.e. the admin is browsing another user).
 *
 * Switching posts to /api/admin/switch (audited server-side) which re-issues
 * the session-bound profile cookie, then reloads. The global fetch wrapper in
 * index.html injects the X-Hermes-CSRF-Token header for same-origin POSTs, so
 * the plain fetch() below is CSRF-protected without doing anything extra.
 *
 * Non-admins: this file is a no-op (the /api/auth/status probe returns
 * admin:false, so nothing is rendered and no admin endpoint is ever called).
 */
(function () {
  'use strict';

  var state = {
    ready: false,
    admin: false,
    actor: '',
    boundProfile: 'default',
    activeProfile: 'default',
    users: [],      // [{key,email,sub,profile,admin,groups,first_login,last_login}]
    profiles: [],   // existing profile names (server list)
    switching: false
  };

  function $(id) { return document.getElementById(id); }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  // Map profile name -> registry user (for resolving the display email).
  function userForProfile(profile) {
    for (var i = 0; i < state.users.length; i++) {
      if (state.users[i].profile === profile) return state.users[i];
    }
    return null;
  }

  // Display name for a profile: prefer the registry email, else the profile id.
  function displayName(profile) {
    var u = userForProfile(profile);
    if (u && u.email) return u.email;
    return profile;
  }

  function ownProfile() { return state.boundProfile || 'default'; }

  function ensureDom() {
    return !!(($('adminUserBtn') && $('adminUserDropdown') && $('adminViewingBanner')));
  }

  function closeDropdown() {
    var dd = $('adminUserDropdown'), btn = $('adminUserBtn');
    if (dd) dd.classList.remove('open');
    if (btn) { btn.classList.remove('active'); btn.setAttribute('aria-expanded', 'false'); }
  }

  function positionDropdown() {
    var dd = $('adminUserDropdown'), btn = $('adminUserBtn');
    if (!dd || !btn) return;
    var rect = btn.getBoundingClientRect();
    var gap = 4;
    var ddW = dd.offsetWidth || 300;
    var left = rect.left + (rect.width / 2) - (ddW / 2);
    left = Math.max(8, Math.min(left, window.innerWidth - ddW - 8));
    dd.style.left = left + 'px';
    dd.style.top = (rect.bottom + gap) + 'px';
    dd.style.bottom = '';
    dd.classList.add('open-below');
  }

  function makeItem(profile, name, meta, isActive, onclick) {
    var row = document.createElement('div');
    row.className = 'profile-opt' + (isActive ? ' active' : '');
    row.innerHTML =
      '<div class="profile-opt-name">' + esc(name) + (isActive ? ' \u2713' : '') + '</div>' +
      (meta ? '<div class="profile-opt-meta">' + esc(meta) + '</div>' : '');
    row.onclick = onclick;
    return row;
  }

  function renderDropdown() {
    var dd = $('adminUserDropdown');
    if (!dd) return;
    dd.innerHTML = '';

    var title = document.createElement('div');
    title.className = 'admin-user-dd-title';
    title.textContent = 'View as user (admin)';
    dd.appendChild(title);

    // Registry users, own profile first, then the rest by email.
    var own = ownProfile();
    var ordered = state.users.slice().sort(function (a, b) {
      if (a.profile === own) return -1;
      if (b.profile === own) return 1;
      return (a.email || '').localeCompare(b.email || '');
    });
    for (var i = 0; i < ordered.length; i++) {
      (function (u) {
        var isActive = u.profile === state.activeProfile;
        var meta = u.admin ? 'admin' : (u.profile === own ? 'me' : u.profile);
        dd.appendChild(makeItem(u.profile, u.email || u.profile, meta, isActive,
          function () { switchTo(u.profile); }));
      })(ordered[i]);
    }

    // Profiles with no registry entry (e.g. legacy / manually created) — still
    // addressable by an admin, labelled so it's clear no SSO user maps to them.
    for (var p = 0; p < state.profiles.length; p++) {
      var profile = state.profiles[p];
      if (userForProfile(profile)) continue;
      dd.appendChild(makeItem(profile, profile, 'no SSO user',
        profile === state.activeProfile,
        (function (pr) { return function () { switchTo(pr); }; })(profile)));
    }

    var divider = document.createElement('div');
    divider.className = 'ws-divider';
    dd.appendChild(divider);

    var back = document.createElement('div');
    back.className = 'profile-opt ws-manage';
    back.textContent = 'Back to my view';
    back.onclick = function () { switchTo(ownProfile()); };
    dd.appendChild(back);

    positionDropdown();
  }

  function switchTo(profile) {
    if (state.switching) return;
    closeDropdown();
    if (!profile || profile === state.activeProfile) return;
    state.switching = true;
    var btn = $('adminUserBtn');
    if (btn) btn.classList.add('switching');
    fetch('/api/admin/switch', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ profile: profile })
    }).then(function (r) {
      if (!r.ok) {
        return r.json().catch(function () { return {}; }).then(function (b) {
          throw new Error((b && (b.error || b.detail)) || ('HTTP ' + r.status));
        });
      }
      // Success: the server re-issued the session-bound profile cookie. Reload
      // so every panel (sessions, tasks, memory, files, sidebar) re-reads from
      // the now-switched active profile.
      location.reload();
    }).catch(function (e) {
      state.switching = false;
      if (btn) btn.classList.remove('switching');
      window.alert('Switch failed: ' + (e && e.message ? e.message : e));
    });
  }

  function updateChrome() {
    var banner = $('adminViewingBanner');
    var label = $('adminViewingLabel');
    var btn = $('adminUserBtn');
    if (!banner || !label || !btn) return;
    var own = ownProfile();
    var viewingOther = state.activeProfile !== own;
    var shown = displayName(viewingOther ? state.activeProfile : own);
    btn.style.display = '';
    var btnLabel = btn.querySelector('#adminUserLabel');
    if (btnLabel) btnLabel.textContent = shown;
    if (viewingOther) {
      label.textContent = 'Viewing as ' + displayName(state.activeProfile) +
        '  \u00b7  profile: ' + state.activeProfile;
      banner.hidden = false;
    } else {
      banner.hidden = true;
    }
  }

  function init() {
    if (!ensureDom()) return;
    fetch('/api/auth/status', { credentials: 'include' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (s) {
        if (!s || !s.admin) return; // not an admin — leave the UI hidden
        state.ready = true;
        state.admin = true;
        state.actor = s.user || '';
        state.boundProfile = s.bound_profile || 'default';
        return fetch('/api/admin/users', { credentials: 'include' })
          .then(function (r) {
            if (!r.ok) throw new Error('HTTP ' + r.status);
            return r.json();
          })
          .then(function (d) {
            state.users = d.users || [];
            state.profiles = d.profiles || [];
            state.activeProfile = d.active_profile || state.boundProfile;
            updateChrome();
          });
      })
      .catch(function (e) {
        console.warn('[admin_user] disabled:', e && e.message ? e.message : e);
      });
  }

  // Public entry points wired via inline onclick in index.html.
  window.adminUserToggle = function (ev) {
    if (!state.admin) return;
    if (ev && ev.stopPropagation) ev.stopPropagation();
    var dd = $('adminUserDropdown');
    if (!dd) return;
    if (dd.classList.contains('open')) { closeDropdown(); return; }
    if (typeof closeProfileDropdown === 'function') closeProfileDropdown();
    if (typeof closeWsDropdown === 'function') closeWsDropdown();
    renderDropdown();
    dd.classList.add('open');
    var btn = $('adminUserBtn');
    if (btn) { btn.classList.add('active'); btn.setAttribute('aria-expanded', 'true'); }
  };

  window.adminUserSwitchToOwn = function () { switchTo(ownProfile()); };

  document.addEventListener('click', function (e) {
    var dd = $('adminUserDropdown'), btn = $('adminUserBtn');
    if (!dd || !dd.classList.contains('open')) return;
    if (dd.contains(e.target) || (btn && btn.contains(e.target))) return;
    closeDropdown();
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') closeDropdown();
  });
  window.addEventListener('resize', function () {
    var dd = $('adminUserDropdown');
    if (dd && dd.classList.contains('open')) positionDropdown();
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
