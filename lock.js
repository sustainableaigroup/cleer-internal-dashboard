// Password gate for the hosted copy. The data and dashboard scripts live in site.bin, sealed with
// AES-GCM. The key is derived from the password with PBKDF2, so the password itself is never stored.
(() => {
  const body = document.body
  const content = document.getElementById('content')
  const root = new URL(body.dataset.prefix || './', location.href)
  const storageName = 'cleer-dashboard-key'
  const decode = text => Uint8Array.from(atob(text), character => character.charCodeAt(0))
  const encode = bytes => btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join(''))

  async function derive(password, lock) {
    const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits'])
    return new Uint8Array(await crypto.subtle.deriveBits({name: 'PBKDF2', hash: 'SHA-256', salt: decode(lock.salt), iterations: lock.iterations}, material, 256))
  }

  async function unseal(raw, sealed) {
    const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt'])
    return new Uint8Array(await crypto.subtle.decrypt({name: 'AES-GCM', iv: sealed.slice(0, 12)}, key, sealed.slice(12)))
  }

  async function valid(raw, lock) {
    try {
      return new TextDecoder().decode(await unseal(raw, decode(lock.check))) === 'CLEER'
    } catch (error) {
      return false
    }
  }

  function stored() {
    for (const store of [sessionStorage, localStorage]) {
      try {
        const item = JSON.parse(store.getItem(storageName) || 'null')
        if (item && item.until > Date.now()) return decode(item.key)
      } catch (error) {
        store.removeItem(storageName)
      }
    }
    return null
  }

  function forget() {
    sessionStorage.removeItem(storageName)
    localStorage.removeItem(storageName)
  }

  function run(code) {
    return new Promise((resolve, reject) => {
      const script = document.createElement('script')
      script.src = URL.createObjectURL(new Blob([code], {type: 'text/javascript'}))
      script.onload = resolve
      script.onerror = reject
      document.head.append(script)
    })
  }

  function notFound() {
    document.getElementById('page-title').textContent = 'Page not found'
    content.innerHTML = '<p>This address is not part of the dashboard.</p>'
    const link = document.createElement('a')
    link.className = 'button primary'
    link.href = root.href
    link.textContent = 'Open the model comparison'
    content.append(link)
  }

  async function unlock(raw) {
    content.innerHTML = '<p>Opening the dashboard</p>'
    const response = await fetch(new URL('site.bin', root), {cache: 'no-cache'})
    const sealed = new Uint8Array(await response.arrayBuffer())
    const packed = await unseal(raw, sealed)
    const bundle = await new Response(new Blob([packed]).stream().pipeThrough(new DecompressionStream('gzip'))).json()
    if (body.dataset.missing) {
      let name = decodeURIComponent(location.pathname.slice(root.pathname.length))
      if (name === '' || name.endsWith('/')) name += 'index.html'
      const page = bundle.pages[name]
      if (!page) return notFound()
      body.dataset.view = page.view
      body.dataset.folder = page.folder
    }
    for (const name of bundle.order) await run(bundle.files[name])
    const button = document.createElement('button')
    button.className = 'button'
    button.textContent = 'Lock'
    button.title = 'Forget the password on this device'
    button.onclick = () => {
      forget()
      location.reload()
    }
    document.querySelector('.header-actions').append(button)
  }

  function ask(lock, message) {
    document.getElementById('page-title').textContent = 'CLEER internal dashboard'
    document.getElementById('page-description').textContent = 'This copy is password protected. Enter the team password to open the data.'
    content.innerHTML = `<form class="panel" id="lock-form"><label class="filter"><span>Password</span><input id="lock-password" type="password" autocomplete="current-password" required></label><label class="check-option"><input id="lock-remember" type="checkbox">Remember on this device for 30 days</label><div class="toolbar"><button class="button primary" type="submit">Unlock</button></div><p class="note warning" id="lock-error" hidden></p></form>`
    const form = document.getElementById('lock-form')
    const error = document.getElementById('lock-error')
    form.style.maxWidth = '440px'
    form.style.display = 'grid'
    form.style.gap = '16px'
    if (message) {
      error.textContent = message
      error.hidden = false
    }
    document.getElementById('lock-password').focus()
    form.onsubmit = async event => {
      event.preventDefault()
      const button = form.querySelector('button')
      button.disabled = true
      button.textContent = 'Checking'
      const raw = await derive(document.getElementById('lock-password').value, lock)
      if (!(await valid(raw, lock))) {
        button.disabled = false
        button.textContent = 'Unlock'
        error.textContent = 'That password is not right.'
        error.hidden = false
        return
      }
      const remember = document.getElementById('lock-remember').checked
      const item = JSON.stringify({key: encode(raw), until: Date.now() + (remember ? 30 : 1) * 86400000})
      sessionStorage.setItem(storageName, item)
      if (remember) localStorage.setItem(storageName, item)
      try {
        await unlock(raw)
      } catch (failure) {
        console.error(failure)
        content.innerHTML = '<p class="note warning">The dashboard could not be opened. Reload the page to try again.</p>'
      }
    }
  }

  async function start() {
    let lock
    try {
      lock = await (await fetch(new URL('lock.json', root), {cache: 'no-cache'})).json()
    } catch (error) {
      content.innerHTML = '<p class="note warning">The dashboard could not be reached. Reload the page to try again.</p>'
      return
    }
    const raw = stored()
    if (raw && await valid(raw, lock)) {
      try {
        return await unlock(raw)
      } catch (failure) {
        console.error(failure)
      }
    }
    forget()
    ask(lock, raw ? 'The password has changed. Enter the new one.' : '')
  }

  start()
})()
