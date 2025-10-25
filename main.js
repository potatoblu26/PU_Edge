/* main.js - PU-Edge frontend "secure-ish" demo logic
   Notes:
   - This is a client-side demo only. For real security, move auth & storage to server-side over HTTPS.
   - Passwords are hashed (SHA-256) before storing. Data is sanitized to prevent XSS.
*/

(() => {
  // ---- utilities ----
  const $ = sel => document.querySelector(sel);
  const $$ = sel => Array.from(document.querySelectorAll(sel));

  // sanitize text for safe insertion
  function esc(s){ 
    if (s === undefined || s === null) return '';
    return String(s)
      .replaceAll('&','&amp;')
      .replaceAll('<','&lt;')
      .replaceAll('>','&gt;')
      .replaceAll('"','&quot;')
      .replaceAll("'",'&#39;');
  }

  // random token
  function randToken(len=24){
    const arr = new Uint8Array(len);
    crypto.getRandomValues(arr);
    return Array.from(arr).map(b => b.toString(16).padStart(2,'0')).join('');
  }

  // SHA-256 hash for password
  async function hashString(str){
    const enc = new TextEncoder();
    const buf = await crypto.subtle.digest('SHA-256', enc.encode(str));
    return Array.from(new Uint8Array(buf)).map(b=>b.toString(16).padStart(2,'0')).join('');
  }

  // local storage helpers
  const DB_KEY = 'puedge_db_v1';
  function readDB(){
    try{
      return JSON.parse(localStorage.getItem(DB_KEY) || '{"users":{},"posts":[],"messages":[],"courses":[],"meetings":[]}');
    }catch(e){
      localStorage.removeItem(DB_KEY);
      return {"users":{},"posts":[],"messages":[],"courses":[],"meetings":[]};
    }
  }
  function writeDB(db){ localStorage.setItem(DB_KEY, JSON.stringify(db)); }

  // session (store only token in sessionStorage)
  function currentSession(){
    return JSON.parse(sessionStorage.getItem('puedge_session') || 'null');
  }
  function setSession(sess){ sessionStorage.setItem('puedge_session', JSON.stringify(sess)); }
  function clearSession(){ sessionStorage.removeItem('puedge_session'); }

  // guard to protect pages that require auth - call at top of page scripts
  function requireAuth(redirectTo='login.html'){
    const s = currentSession();
    if(!s || !s.token) {
      window.location.href = redirectTo;
      return null;
    }
    const db = readDB();
    const user = db.users[s.email];
    if(!user || user.sessionToken !== s.token){
      clearSession();
      window.location.href = redirectTo;
      return null;
    }
    return user;
  }

// --- NEW helper: device fingerprint (simple, non-perfect) ---
function getDeviceId(){
  // create a stable per-browser id stored in localStorage
  let d = localStorage.getItem('puedge_device_id');
  if(!d){
    d = randToken(12);
    localStorage.setItem('puedge_device_id', d);
  }
  return d;
}

// --- UPDATED handleSignup: store phone and encrypted-sensitive-bucket ---
async function handleSignup(form){
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const name = form.querySelector('[name=name]').value.trim();
    const email = form.querySelector('[name=email]').value.trim().toLowerCase();
    const phone = form.querySelector('[name=phone]').value.trim();
    const pwd = form.querySelector('[name=password]').value;
    const confirm = form.querySelector('[name=confirm]').value;
    if(!name || !email || !pwd || !phone){ alert('Please fill all required fields'); return; }
    if(pwd !== confirm){ alert('Passwords do not match'); return; }
    const db = readDB();
    if(db.users[email]){ alert('Account with that email already exists'); return; }
    const phash = await hashString(pwd);

    // create an encrypted "sensitive" bucket encrypted with user's password (empty initially)
    const sensitive = {
      profile: { bio: '', avatarData: null },
      messages: [],
      posts: [],
      canvas: {}
    };
    const encrypted = await encryptData(sensitive, pwd);

    const user = {
      name: esc(name),
      email,
      phone,               // store contact for SMS (server should verify)
      pwdHash: phash,
      role: 'Student',
      status: 'active',
      // store only encrypted sensitive data and metadata
      encryptedData: encrypted,
      devices: [],         // list of known deviceIds
      sessionToken: null,
      createdAt: Date.now()
    };
    db.users[email] = user;
    writeDB(db);
    alert('Account created — log in now');
    window.location.href = 'login.html';
  });
}

// --- UPDATED handleLogin: decrypt sensitive on successful login and device detection ---
async function handleLogin(form){
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const email = form.querySelector('[name=email]').value.trim().toLowerCase();
    const pwd = form.querySelector('[name=password]').value;
    if(!email || !pwd){ alert('Fill login fields'); return; }
    const db = readDB();
    const user = db.users[email];
    if(!user){ alert('No account found'); return; }
    const phash = await hashString(pwd);
    if(phash !== user.pwdHash){ alert('Incorrect password'); return; }

    // Try decrypt sensitive blob
    let sensitive = null;
    try {
      sensitive = await decryptData(user.encryptedData, pwd);
    } catch(e){
      console.error('decrypt failed', e);
      alert('Unable to decrypt account data. If you changed your password incorrectly this can happen.');
      return;
    }

    // create session token and save decrypted data in memory session (not localStorage)
    const token = randToken(18);
    user.sessionToken = token;
    // store decryptedSensitive in sessionStorage but encrypted with session token (so it's not raw)
    // Simple option: put sensitive object into sessionStorage (short-lived); attacker with browser control can still read it.
    // For stronger protection, keep the decrypted data only in a in-memory JS variable; here we store session metadata and a sessionKey placeholder.
    writeDB(db);
    setSession({ email, token });

    // Device detection
    const deviceId = getDeviceId();
    const isKnown = Array.isArray(user.devices) && user.devices.includes(deviceId);
    if(!isKnown){
      // mark login as suspicious: call server endpoint to SMS user (server will use Twilio/MessageBird)
      // payload: email, phone, deviceInfo, reason
      fetch('/api/notify-sms', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({
          email: user.email,
          phone: user.phone,
          reason: 'new_device_login',
          deviceInfo: {
            deviceId, ua: navigator.userAgent, time: new Date().toISOString()
          }
        })
      }).catch(err => console.warn('notify-sms failed', err));

      // optionally: require user to confirm via SMS before granting full session; for demo we add device after notifying
      if(!user.devices) user.devices = [];
      user.devices.push(deviceId);
      db.users[email] = user;
      writeDB(db);
    }

    // redirect to index
    window.location.href = 'index.html';
  });
}

// --- UPDATED requireAuth: check session token against stored user sessionToken ---
function requireAuth(redirectTo='login.html'){
  const s = currentSession();
  if(!s || !s.token) {
    window.location.href = redirectTo;
    return null;
  }
  const db = readDB();
  const user = db.users[s.email];
  if(!user || user.sessionToken !== s.token){
    clearSession();
    window.location.href = redirectTo;
    return null;
  }
  return user;
}

  // ---- UI binding for login/signup ----
  async function handleSignup(form){
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const name = form.querySelector('[name=name]').value.trim();
      const email = form.querySelector('[name=email]').value.trim().toLowerCase();
      const pwd = form.querySelector('[name=password]').value;
      const confirm = form.querySelector('[name=confirm]').value;
      if(!name || !email || !pwd){ alert('Please fill all required fields'); return; }
      if(pwd !== confirm){ alert('Passwords do not match'); return; }
      const db = readDB();
      if(db.users[email]){ alert('Account with that email already exists'); return; }
      const phash = await hashString(pwd);
      // user object - sanitize stored public strings
      const user = {
        name: esc(name),
        email,
        pwdHash: phash,
        role: 'Student', // default role
        status: 'active',
        bio: '',
        avatarData: null, // base64 preview
        sessionToken: null,
        createdAt: Date.now()
      };
      db.users[email] = user;
      writeDB(db);
      alert('Account created — log in now');
      window.location.href = 'login.html';
    });
  }

  async function handleLogin(form){
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const email = form.querySelector('[name=email]').value.trim().toLowerCase();
      const pwd = form.querySelector('[name=password]').value;
      if(!email || !pwd){ alert('Fill login fields'); return; }
      const db = readDB();
      const user = db.users[email];
      if(!user){ alert('No account found'); return; }
      const phash = await hashString(pwd);
      if(phash !== user.pwdHash){ alert('Incorrect password'); return; }
      // create session token
      const token = randToken(18);
      user.sessionToken = token;
      db.users[email] = user;
      writeDB(db);
      setSession({ email, token });
      // redirect to role-aware index
      window.location.href = 'index.html';
    });
  }

  // ---- profile save / edit ----
  function bindProfilePage(){
    const user = requireAuth('login.html');
    if(!user) return;
    // fill fields
    $('#profile-name').value = user.name;
    $('#profile-email').textContent = user.email;
    $('#profile-role').value = user.role;
    $('#profile-bio').value = user.bio || '';
    $('#profile-status').value = user.status || 'active';
    if(user.avatarData){
      $('#profile-avatar-preview').src = user.avatarData;
    }

    // avatar preview
    $('#profile-avatar').addEventListener('change', (ev)=>{
      const f = ev.target.files[0];
      if(!f) return;
      const reader = new FileReader();
      reader.onload = e => { $('#profile-avatar-preview').src = e.target.result; $('#profile-avatar-preview').classList.remove('hidden'); };
      reader.readAsDataURL(f);
    });

    // save
    $('#profile-save').addEventListener('click', ()=>{
      const db = readDB();
      const s = currentSession();
      const u = db.users[s.email];
      u.name = esc($('#profile-name').value.trim()) || u.name;
      u.role = $('#profile-role').value;
      u.bio = esc($('#profile-bio').value.trim());
      u.status = $('#profile-status').value;
      if($('#profile-avatar-preview').src && $('#profile-avatar-preview').src.startsWith('data:')) u.avatarData = $('#profile-avatar-preview').src;
      db.users[s.email] = u;
      writeDB(db);
      alert('Profile updated');
      // refresh homepage if on index
      if(window.location.pathname.endsWith('index.html') || window.location.pathname === '/') location.reload();
    });

    $('#profile-logout').addEventListener('click', ()=>{
      const db = readDB();
      const s = currentSession();
      if(s && db.users[s.email]) db.users[s.email].sessionToken = null;
      writeDB(db);
      clearSession();
      window.location.href = 'login.html';
    });
  }

  // ---- index / role-based home rendering ----
  function bindIndexPage(){
    const user = requireAuth('login.html');
    if(!user) return;
    // personalize header
    $('#hdr-user-name').textContent = user.name;
    $('#hdr-role').textContent = user.role;
    if(user.avatarData) $('#hdr-avatar').src = user.avatarData;

    // role-dependent banner and quick-links
    const role = user.role;
    const left = $('#home-left');
    const quick = $('#home-quick');
    left.innerHTML = '';
    quick.innerHTML = '';

    // consistent common actions
    const commonCards = (who) => [
      {title:'Canvas',desc:'Announcements • Courses • Grades', href:'canvas-course.html'},
      {title:'Messenger',desc:'Chat • Call • Video', href:'messenger-chats.html'},
      {title:'Meetings',desc:'Zoom scheduling • Join', href:'zoom-meetings.html'}
    ];

    if(role === 'Student'){
      left.innerHTML = `<h3>Welcome, ${esc(user.name)}</h3><p class="small">Student dashboard — your classes and recent activity.</p>`;
      commonCards(role).forEach(c => {
        const el = document.createElement('div');
        el.className = 'card';
        el.innerHTML = `<strong>${c.title}</strong><p style="margin:6px 0 0;color:var(--muted);font-size:13px">${c.desc}</p>`;
        quick.appendChild(el);
      });
    } else if(role === 'Instructor'){
      left.innerHTML = `<h3>Welcome, ${esc(user.name)}</h3><p class="small">Instructor dashboard — manage courses & announcements.</p>`;
      commonCards(role).forEach(c => {
        const el = document.createElement('div');
        el.className = 'card';
        el.innerHTML = `<strong>${c.title}</strong><p style="margin:6px 0 0;color:var(--muted);font-size:13px">${c.desc}</p>`;
        quick.appendChild(el);
      });
      // instructor quick tools
      const createCourseBtn = document.createElement('a');
      createCourseBtn.className = 'btn';
      createCourseBtn.href = '#';
      createCourseBtn.textContent = 'Create Course';
      createCourseBtn.addEventListener('click', (e)=>{ e.preventDefault(); const title = prompt('Course title'); if(!title) return; const db = readDB(); db.courses.push({title:esc(title), instructor:user.email, id:randToken(6)}); writeDB(db); alert('Course created'); });
      quick.appendChild(createCourseBtn);
    } else if(role === 'Dean'){
      left.innerHTML = `<h3>Welcome, ${esc(user.name)}</h3><p class="small">Dean dashboard — admin overview & user management tools.</p>`;
      commonCards(role).forEach(c => {
        const el = document.createElement('div');
        el.className = 'card';
        el.innerHTML = `<strong>${c.title}</strong><p style="margin:6px 0 0;color:var(--muted);font-size:13px">${c.desc}</p>`;
        quick.appendChild(el);
      });
      const manageBtn = document.createElement('a');
      manageBtn.className = 'btn';
      manageBtn.href = '#';
      manageBtn.textContent = 'Manage Users';
      manageBtn.addEventListener('click', (e)=>{ e.preventDefault(); const db = readDB(); const emails = Object.keys(db.users).join('\n'); alert('Users:\n'+emails); });
      quick.appendChild(manageBtn);
    }

    // feed rendering
    renderFeed();

    // meetings and upcoming (right side)
    renderUpcoming();
  }

  // ---- feed functions (facebook-style) ----
  function renderFeed(){
    const db = readDB();
    const feed = $('#feed');
    if(!feed) return;
    feed.innerHTML = '';
    // post creation box only if logged in
    const s = currentSession();
    const user = s ? readDB().users[s.email] : null;
    if(user){
      const box = document.createElement('div');
      box.className = 'card';
      box.innerHTML = `
        <div style="display:flex;gap:10px;align-items:center">
          <div style="width:48px;height:48px;border-radius:8px;background:rgba(255,255,255,0.03);display:flex;align-items:center;justify-content:center">${user.name.split(' ').map(n=>n[0]).slice(0,2).join('')}</div>
          <textarea id="new-post-text" placeholder="What's on your mind?" style="flex:1;border-radius:12px;padding:12px;background:transparent;border:1px solid var(--glass-border);min-height:60px;color:inherit"></textarea>
        </div>
        <div style="margin-top:10px;display:flex;justify-content:flex-end">
          <button id="post-create-btn" class="btn">Post</button>
        </div>
      `;
      feed.appendChild(box);
      $('#post-create-btn').addEventListener('click', ()=>{
        const text = $('#new-post-text').value.trim();
        if(!text) return alert('Write something first');
        const db2 = readDB();
        db2.posts.unshift({id:randToken(8),author:user.email, text:esc(text), createdAt:Date.now()});
        writeDB(db2);
        $('#new-post-text').value = '';
        renderFeed();
      });
    }

    // show posts
    const db2 = readDB();
    db2.posts.forEach(post => {
      const u = db2.users[post.author] || {name:'Unknown'};
      const card = document.createElement('div');
      card.className = 'card';
      const time = new Date(post.createdAt).toLocaleString();
      card.innerHTML = `<strong>${esc(u.name)}</strong> <div class="small" style="margin-top:4px">${time}</div><p style="margin-top:8px;color:var(--muted)">${post.text}</p>`;
      feed.appendChild(card);
    });
    if(db2.posts.length === 0){
      const card = document.createElement('div');
      card.className = 'card';
      card.innerHTML = `<p style="margin:0;color:var(--muted)">No posts yet — be the first to share!</p>`;
      feed.appendChild(card);
    }
  }

  // ---- meetings list rendering ----
  function renderUpcoming(){
    const db = readDB();
    const ul = $('#upcoming-list');
    if(!ul) return;
    ul.innerHTML = '';
    if(db.meetings.length === 0){
      ul.innerHTML = '<p class="small" style="margin:0;color:var(--muted)">No upcoming meetings.</p>';
      return;
    }
    db.meetings.forEach(m => {
      const div = document.createElement('div');
      div.className = 'card';
      div.innerHTML = `<strong>${esc(m.title)}</strong><p style="color:var(--muted);margin-top:6px">${esc(m.time)}</p><p style="margin-top:8px"><a class="btn" href="${esc(m.link)}">Join</a></p>`;
      ul.appendChild(div);
    });
  }

  // ---- messenger features (simple) ----
  function bindMessengerPage(){
    const user = requireAuth('login.html');
    if(!user) return;
    $('#msgr-username').textContent = user.name;
    renderContacts();
    renderMessages();

    $('#msgr-send').addEventListener('click', ()=>{
      const msg = $('#msgr-input').value.trim();
      if(!msg) return;
      const db = readDB();
      const s = currentSession();
      db.messages.push({id:randToken(8),from:s.email,text:esc(msg),createdAt:Date.now()});
      writeDB(db);
      $('#msgr-input').value = '';
      renderMessages();
    });
  }
  function renderContacts(){
    const db = readDB();
    const cbox = $('#contacts-list');
    if(!cbox) return;
    cbox.innerHTML = '';
    Object.values(db.users).forEach(u => {
      const el = document.createElement('div');
      el.className = 'contact';
      el.innerHTML = `<strong>${esc(u.name)}</strong><div style="font-size:12px;color:var(--muted)">${esc(u.role)}</div>`;
      el.addEventListener('click', ()=>{ alert('Opened chat with '+u.name+' (demo)'); });
      cbox.appendChild(el);
    });
  }
  function renderMessages(){
    const db = readDB();
    const box = $('#messages-list');
    if(!box) return;
    box.innerHTML = '';
    db.messages.slice(-40).forEach(m=>{
      const s = db.users[m.from] || {name:'Unknown'};
      const el = document.createElement('div');
      el.className = 'msg in';
      el.innerHTML = `<strong>${esc(s.name)}</strong><div style="font-size:12px;color:var(--muted)">${new Date(m.createdAt).toLocaleTimeString()}</div><div style="margin-top:6px">${m.text}</div>`;
      box.appendChild(el);
    });
    box.scrollTop = box.scrollHeight;
  }

  // ---- canvas page binding ----
  function bindCanvasPage(){
    const user = requireAuth('login.html');
    if(!user) return;
    $('#canvas-user').textContent = user.name;
    renderCourses();
    $('#canvas-submit-assignment').addEventListener('click', ()=>{
      alert('Assignment submitted (demo)');
    });
  }
  function renderCourses(){
    const db = readDB();
    const area = $('#course-list');
    if(!area) return;
    area.innerHTML = '';
    const myCourses = db.courses.filter(c => c.instructor === currentSession().email || true); // show all for demo
    myCourses.forEach(c=>{
      const el = document.createElement('div');
      el.className = 'card';
      el.innerHTML = `<strong>${esc(c.title)}</strong><p style="color:var(--muted)">${esc(c.instructor)}</p>`;
      area.appendChild(el);
    });
    if(myCourses.length === 0){
      area.innerHTML = `<div class="card"><p style="color:var(--muted)">No courses yet</p></div>`;
    }
  }

  // ---- zoom page binding ----
  function bindZoomPage(){
    const user = requireAuth('login.html');
    if(!user) return;
    renderZoomList();
    $('#zoom-create').addEventListener('click', ()=>{
      const title = prompt('Meeting title'); if(!title) return;
      const time = prompt('Time (e.g. Oct 30, 2:00 PM)'); if(!time) return;
      const link = 'https://zoom.us/j/'+randToken(8);
      const db = readDB();
      db.meetings.push({title:esc(title), time:esc(time), link, createdBy: user.email});
      writeDB(db);
      renderZoomList();
      alert('Meeting created (demo)');
    });
  }
  function renderZoomList(){
    const db = readDB();
    const area = $('#zoom-list');
    if(!area) return;
    area.innerHTML = '';
    db.meetings.forEach(m=>{
      const el = document.createElement('div');
      el.className = 'card';
      el.innerHTML = `<strong>${esc(m.title)}</strong><p class="small">${esc(m.time)}</p><p style="margin-top:8px"><a class="btn" href="${esc(m.link)}" target="_blank">Join</a></p>`;
      area.appendChild(el);
    });
    if(db.meetings.length === 0) area.innerHTML = `<div class="card"><p style="color:var(--muted)">No scheduled meetings</p></div>`;
  }

  // ---- account page helper to show simple header info ----
  function bindCommonHeader(){
    const s = currentSession();
    if(!s) return;
    const db = readDB();
    const user = db.users[s.email];
    if(!user) return;
    const avatar = document.querySelectorAll('.hdr-avatar');
    avatar.forEach(img => {
      if(user.avatarData) img.src = user.avatarData;
      else img.src = '';
    });
    const names = document.querySelectorAll('.hdr-username');
    names.forEach(n => n.textContent = user.name);
  }

  // ---- theme toggle ----
  function bindTheme(){
    const btn = $('#theme-toggle');
    if(!btn) return;
    const theme = localStorage.getItem('puedge_theme') || 'dark';
    if(theme === 'light') document.documentElement.setAttribute('data-theme','light');
    btn.addEventListener('click', ()=>{
      const now = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      if(now === 'light') document.documentElement.setAttribute('data-theme','light'); else document.documentElement.removeAttribute('data-theme');
      localStorage.setItem('puedge_theme', now);
    });
  }

  // ---- init: bind based on page ----
  document.addEventListener('DOMContentLoaded', () => {
    // common bindings
    bindTheme();
    // page-specific
    const path = window.location.pathname.split('/').pop();
    if(path === '' || path === 'index.html'){
      try{ bindIndexPage(); }catch(e){ console.warn(e); }
    } else if(path === 'signup.html'){
      const f = document.getElementById('signup-form'); if(f) handleSignup(f);
    } else if(path === 'login.html'){
      const f = document.getElementById('login-form'); if(f) handleLogin(f);
    } else if(path === 'profile.html'){
      bindProfilePage();
    } else if(path === 'messenger-chats.html'){
      bindMessengerPage();
    } else if(path === 'canvas-course.html'){
      bindCanvasPage();
    } else if(path === 'zoom-meetings.html'){
      bindZoomPage();
    }

    // header common
    bindCommonHeader();
  });

  // expose some helpers for debugging (remove in production)
  window.__puedge_dbg = { readDB, writeDB, randToken, hashString };
})();

// --- strong crypto helpers ---
async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 150000, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptData(data, password) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(data)));
  return {
    salt: Array.from(salt),
    iv: Array.from(iv),
    data: Array.from(new Uint8Array(ciphertext))
  };
}

async function decryptData(encrypted, password) {
  const { salt, iv, data } = encrypted;
  const key = await deriveKey(password, new Uint8Array(salt));
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: new Uint8Array(iv) },
    key,
    new Uint8Array(data)
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

