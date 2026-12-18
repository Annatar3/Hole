import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'fs'
import http from 'http'
import path from 'path'
import { freePort, makeTempHome, removeTempHome, spawnHole, stopProcess, waitForOutput } from '../helpers.js'

function get (port, urlPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: urlPath, headers: { host: `127.0.0.1:${port}`, ...headers } }, (res) => {
      let body = ''
      res.on('data', (c) => { body += c })
      res.on('end', () => resolve({ status: res.statusCode, body }))
    })
    req.on('error', reject)
    req.end()
  })
}

test('dashboard gives its page and API only to a local request that has the token', { timeout: 60000 }, async () => {
  const home = makeTempHome('hole-dashboard-auth-')
  // The dashboard opens a browser on start. A stub keeps the test headless.
  const bin = path.join(home, 'bin')
  fs.mkdirSync(bin)
  for (const opener of ['xdg-open', 'open']) fs.writeFileSync(path.join(bin, opener), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
  let dash
  try {
    const port = await freePort()
    dash = spawnHole(['dashboard', '--port', String(port)], { home, extraEnv: { PATH: `${bin}${path.delimiter}${process.env.PATH}` } })
    const out = await waitForOutput(dash, /Press Ctrl\+C to stop/, { timeoutMs: 30000 })
    const token = out.match(/\?token=([0-9a-f]+)/)[1]

    const anonymous = await get(port, '/')
    assert.equal(anonymous.status, 401)
    assert.equal(anonymous.body.includes(token), false)
    assert.equal((await get(port, '/?token=wrong')).status, 401)
    assert.equal((await get(port, `/?token=${token}`)).status, 200)

    assert.equal((await get(port, '/api/devices')).status, 401)
    assert.equal((await get(port, '/api/devices', { authorization: `Bearer ${token}` })).status, 200)
    assert.equal((await get(port, `/?token=${token}`, { host: `rebind.example:${port}` })).status, 403)
    assert.equal((await get(port, '/api/devices', { authorization: `Bearer ${token}`, origin: 'https://other.example' })).status, 403)
  } finally {
    await stopProcess(dash)
    removeTempHome(home)
  }
})

function request (port, method, urlPath, token, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: urlPath, headers: { host: `127.0.0.1:${port}`, authorization: `Bearer ${token}`, 'content-type': 'application/json' } }, (res) => {
      let data = ''
      res.on('data', (c) => { data += c })
      res.on('end', () => resolve({ status: res.statusCode, body: data }))
    })
    req.on('error', reject)
    req.end(body)
  })
}

// The page's own copy of a top-level function, as the browser gets it.
function pageFunction (html, name) {
  const start = html.indexOf(`function ${name}(`)
  assert.notEqual(start, -1, `${name} is on the page`)
  return html.slice(start, html.indexOf('\n}\n', start) + 2)
}

test('the dashboard ACL tab shows access, expiry and open mode, and its API refuses bad input', { timeout: 60000 }, async () => {
  const vm = await import('node:vm')
  const home = makeTempHome('hole-dashboard-acl-')
  const bin = path.join(home, 'bin')
  fs.mkdirSync(bin)
  for (const opener of ['xdg-open', 'open']) fs.writeFileSync(path.join(bin, opener), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
  let dash
  try {
    const port = await freePort()
    dash = spawnHole(['dashboard', '--port', String(port)], { home, extraEnv: { PATH: `${bin}${path.delimiter}${process.env.PATH}` } })
    const out = await waitForOutput(dash, /Press Ctrl\+C to stop/, { timeoutMs: 30000 })
    const token = out.match(/\?token=([0-9a-f]+)/)[1]
    const html = (await get(port, `/?token=${token}`)).body

    const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1])
    assert.ok(scripts.length, 'the page has inline script')
    for (const js of scripts) new vm.Script(js)

    const body = { innerHTML: '', querySelectorAll: () => [] }
    const ctx = vm.createContext({ document: { getElementById: (id) => id === 'device-acl-body' ? body : null }, Date })
    vm.runInContext(['esc', 'aclTimeLeft', 'renderDeviceAcl'].map(n => pageFunction(html, n)).join('\n'), ctx)
    const render = (...args) => { ctx.args = args; vm.runInContext('renderDeviceAcl.apply(null, args)', ctx); return body.innerHTML }

    const A = 'a'.repeat(64)
    const B = 'b'.repeat(64)
    const closed = render({ laptop: A, 'guest-bbbbbbbb': { key: B, services: ['web'], expires: Date.now() + 2 * 3600e3 - 1000 } }, false)
    assert.match(closed, /laptop[\s\S]*all services/)
    assert.match(closed, /web \(2h left\)/)
    assert.match(closed, new RegExp(`data-full="${A}"`), 'the copied key is the key alone')
    assert.doesNotMatch(closed, /No permanent device/)
    assert.match(render({ g: { key: B, expires: Date.now() - 1 } }, true), /No permanent device is listed[\s\S]*all services \(expired\)/)
    assert.match(render({}, true), /Open mode/)
    assert.match(render({}, true, 'Guest entries removed with it: g'), /Guest entries removed with it: g/)
    const hostile = render({ '<img src=x onerror=alert(1)>': A }, false)
    assert.doesNotMatch(hostile, /<img/, 'entry names from the remote file are escaped')

    const api = (method, p, b) => request(port, method, `/api/device-acl/${p}`, token, b)
    const unknown = await api('GET', 'nosuch')
    assert.equal(unknown.status, 404)
    assert.match(JSON.parse(unknown.body).error, /Unknown device "nosuch"/)
    assert.equal((await api('POST', 'nosuch', '{not json')).status, 400)
    assert.equal((await api('POST', 'nosuch', JSON.stringify({ name: 'x' }))).status, 400)
    assert.equal((await api('DELETE', 'nosuch')).status, 400)
    assert.equal((await api('POST', 'nosuch', 'null')).status, 400)
    assert.equal((await api('GET', '%E0%A4%A')).status, 400, 'a malformed escape is a bad request')
    assert.equal((await api('GET', 'nosuch')).status, 404, 'and the dashboard is still up after it')
  } finally {
    await stopProcess(dash)
    removeTempHome(home)
  }
})
