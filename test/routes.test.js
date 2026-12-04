'use strict'

const { test } = require('node:test')
const Fastify = require('fastify')
const helmet = require('..')

test('It should apply route specific helmet options over the global options', async (t) => {
  t.plan(2)

  const fastify = Fastify()
  await fastify.register(helmet, { global: true })

  fastify.get('/', { helmet: { frameguard: false } }, (_request, reply) => {
    reply.send({ hello: 'world' })
  })

  const response = await fastify.inject({
    method: 'GET',
    path: '/'
  })

  const notExpected = {
    'x-frame-options': 'SAMEORIGIN'
  }

  const expected = {
    'x-dns-prefetch-control': 'off',
    'x-download-options': 'noopen',
    'x-content-type-options': 'nosniff',
    'x-xss-protection': '0'
  }

  const actualResponseHeaders = {
    'x-dns-prefetch-control': response.headers['x-dns-prefetch-control'],
    'x-download-options': response.headers['x-download-options'],
    'x-content-type-options': response.headers['x-content-type-options'],
    'x-xss-protection': response.headers['x-xss-protection']
  }

  t.assert.notDeepStrictEqual(
    response.headers['x-frame-options'],
    notExpected['x-frame-options']
  )
  t.assert.deepStrictEqual(actualResponseHeaders, expected)
})

test('It should disable helmet on specific route when route `helmet` option is set to `false`', async (t) => {
  t.plan(2)

  const fastify = Fastify()
  await fastify.register(helmet, { global: true })

  fastify.get('/disabled', { helmet: false }, (_request, reply) => {
    reply.send({ hello: 'disabled' })
  })

  fastify.get('/enabled', (_request, reply) => {
    reply.send({ hello: 'enabled' })
  })

  const helmetHeaders = {
    'x-frame-options': 'SAMEORIGIN',
    'x-dns-prefetch-control': 'off',
    'x-download-options': 'noopen',
    'x-content-type-options': 'nosniff',
    'x-xss-protection': '0'
  }

  await fastify
    .inject({
      method: 'GET',
      path: '/disabled'
    })
    .then((response) => {
      const actualResponseHeaders = {
        'x-frame-options': response.headers['x-frame-options'],
        'x-dns-prefetch-control': response.headers['x-dns-prefetch-control'],
        'x-download-options': response.headers['x-download-options'],
        'x-content-type-options': response.headers['x-content-type-options'],
        'x-xss-protection': response.headers['x-xss-protection']
      }

      t.assert.notDeepStrictEqual(actualResponseHeaders, helmetHeaders)
    })
    .catch((err) => {
      t.assert.fail(err)
    })

  await fastify
    .inject({
      method: 'GET',
      path: '/enabled'
    })
    .then((response) => {
      const actualResponseHeaders = {
        'x-frame-options': response.headers['x-frame-options'],
        'x-dns-prefetch-control': response.headers['x-dns-prefetch-control'],
        'x-download-options': response.headers['x-download-options'],
        'x-content-type-options': response.headers['x-content-type-options'],
        'x-xss-protection': response.headers['x-xss-protection']
      }
      t.assert.deepStrictEqual(actualResponseHeaders, helmetHeaders)
    })
    .catch((err) => {
      t.assert.fail(err)
    })
})

test('It should add CSPNonce decorator and hooks when route `enableCSPNonces` option is set to `true`', async (t) => {
  t.plan(4)

  const fastify = Fastify()

  await fastify.register(helmet, {
    global: false,
    enableCSPNonces: false,
    contentSecurityPolicy: {
      directives: {
        'script-src': ["'self'", "'unsafe-eval'", "'unsafe-inline'"],
        'style-src': ["'self'", "'unsafe-inline'"]
      }
    }
  })

  fastify.get(
    '/',
    {
      helmet: {
        enableCSPNonces: true
      }
    },
    (_request, reply) => {
      t.assert.ok(reply.cspNonce)
      reply.send(reply.cspNonce)
    }
  )

  const response = await fastify.inject({ method: 'GET', path: '/' })
  const cspCache = response.json()

  const expected = {
    'content-security-policy': `default-src 'self';base-uri 'self';font-src 'self' https: data:;form-action 'self';frame-ancestors 'self';img-src 'self' data:;object-src 'none';script-src 'self' 'unsafe-eval' 'unsafe-inline' 'nonce-${cspCache.script}';script-src-attr 'none';style-src 'self' 'unsafe-inline' 'nonce-${cspCache.style}';upgrade-insecure-requests`
  }

  const actualResponseHeaders = {
    'content-security-policy': response.headers['content-security-policy']
  }
  t.assert.ok(cspCache.script)
  t.assert.ok(cspCache.style)
  t.assert.deepStrictEqual(actualResponseHeaders, expected)
})

test('It should add CSPNonce decorator and hooks with default options when route `enableCSPNonces` option is set to `true`', async (t) => {
  t.plan(8)

  const fastify = Fastify()

  await fastify.register(helmet, {
    global: false,
    enableCSPNonces: false
  })

  fastify.get('/no-csp', (_request, reply) => {
    t.assert.equal(reply.cspNonce, null)
    reply.send({ message: 'no csp' })
  })

  fastify.get(
    '/with-csp',
    {
      helmet: {
        enableCSPNonces: true
      }
    },
    (_request, reply) => {
      t.assert.ok(reply.cspNonce)
      reply.send(reply.cspNonce)
    }
  )

  fastify.inject({
    method: 'GET',
    path: '/no-csp'
  })

  let response

  response = await fastify.inject({ method: 'GET', path: '/with-csp' })
  const cspCache = response.json()
  t.assert.ok(cspCache.script)
  t.assert.ok(cspCache.style)

  response = await fastify.inject({ method: 'GET', path: '/with-csp' })
  const newCsp = response.json()
  t.assert.notEqual(cspCache, newCsp)
  t.assert.ok(cspCache.script)
  t.assert.ok(cspCache.style)
})

test('It should not add CSPNonce decorator when route `enableCSPNonces` option is set to `false`', async (t) => {
  t.plan(8)

  const fastify = Fastify()

  await fastify.register(helmet, {
    global: true,
    enableCSPNonces: true
  })

  fastify.get('/with-csp', (_request, reply) => {
    t.assert.ok(reply.cspNonce)
    reply.send(reply.cspNonce)
  })

  fastify.get(
    '/no-csp',
    { helmet: { enableCSPNonces: false } },
    (_request, reply) => {
      t.assert.equal(reply.cspNonce, null)
      reply.send({ message: 'no csp' })
    }
  )

  fastify.inject({
    method: 'GET',
    path: '/no-csp'
  })

  let response

  response = await fastify.inject({ method: 'GET', path: '/with-csp' })
  const cspCache = response.json()
  t.assert.ok(cspCache.script)
  t.assert.ok(cspCache.style)

  response = await fastify.inject({ method: 'GET', path: '/with-csp' })
  const newCsp = response.json()
  t.assert.notEqual(cspCache, newCsp)
  t.assert.ok(cspCache.script)
  t.assert.ok(cspCache.style)
})

test('It should inherit global enableCSPNonces on routes with custom helmet options', async (t) => {
  t.plan(4)

  const fastify = Fastify()

  await fastify.register(helmet, {
    global: true,
    enableCSPNonces: true
  })

  fastify.get(
    '/custom',
    { helmet: { frameguard: false } },
    (_request, reply) => {
      t.assert.ok(reply.cspNonce)
      reply.send(reply.cspNonce)
    }
  )

  const response = await fastify.inject({ method: 'GET', path: '/custom' })
  const csp = response.json()
  t.assert.ok(csp.script)
  t.assert.ok(csp.style)
  t.assert.ok(response.headers['content-security-policy'].includes(csp.script))
})

test('It should inherit global enableCSPNonces on routes with custom helmet options when global is false', async (t) => {
  t.plan(6)

  const fastify = Fastify()

  await fastify.register(helmet, {
    global: false,
    enableCSPNonces: true
  })

  fastify.get('/unconfigured', (_request, reply) => {
    reply.send({ unconfigured: true })
  })

  fastify.get(
    '/custom',
    { helmet: { frameguard: false } },
    (_request, reply) => {
      t.assert.ok(reply.cspNonce)
      reply.send(reply.cspNonce)
    }
  )

  const unconfiguredResponse = await fastify.inject({ method: 'GET', path: '/unconfigured' })
  t.assert.equal(unconfiguredResponse.statusCode, 200)
  t.assert.equal(unconfiguredResponse.headers['content-security-policy'], undefined)

  const customResponse = await fastify.inject({ method: 'GET', path: '/custom' })
  const csp = customResponse.json()
  t.assert.ok(csp.script)
  t.assert.ok(csp.style)
  t.assert.ok(customResponse.headers['content-security-policy'].includes(csp.script))
})

test('It should not set default directives when route useDefaults is set to `false`', async (t) => {
  t.plan(1)

  const fastify = Fastify()

  await fastify.register(helmet, {
    global: false,
    enableCSPNonces: false,
    contentSecurityPolicy: {
      directives: {}
    }
  })

  fastify.get(
    '/',
    {
      helmet: {
        contentSecurityPolicy: {
          useDefaults: false,
          directives: {
            'default-src': ["'self'"],
            'script-src': ["'self'", "'unsafe-eval'", "'unsafe-inline'"],
            'style-src': ["'self'", "'unsafe-inline'"]
          }
        }
      }
    },
    (_request, reply) => {
      reply.send({ hello: 'world' })
    }
  )

  const response = await fastify.inject({ method: 'GET', path: '/' })

  const expected = {
    'content-security-policy':
      "default-src 'self';script-src 'self' 'unsafe-eval' 'unsafe-inline';style-src 'self' 'unsafe-inline'"
  }

  const actualResponseHeaders = {
    'content-security-policy': response.headers['content-security-policy']
  }

  t.assert.deepStrictEqual(actualResponseHeaders, expected)
})

test('It should not set `content-security-policy` header, if route contentSecurityPolicy is false', async (t) => {
  t.plan(1)

  const fastify = Fastify()

  await fastify.register(helmet, {
    global: false,
    enableCSPNonces: false,
    contentSecurityPolicy: {
      directives: {}
    }
  })

  fastify.get(
    '/',
    {
      helmet: {
        contentSecurityPolicy: false
      }
    },
    (_request, reply) => {
      reply.send({ hello: 'world' })
    }
  )

  const response = await fastify.inject({ method: 'GET', path: '/' })

  const expected = {
    'content-security-policy': undefined
  }

  const actualResponseHeaders = {
    'content-security-policy': response.headers['content-security-policy']
  }

  t.assert.deepStrictEqual(actualResponseHeaders, expected)
})

test('It should be able to conditionally apply the middlewares through the `helmet` reply decorator', async (t) => {
  t.plan(10)

  const fastify = Fastify()
  await fastify.register(helmet, { global: false })

  fastify.get('/:condition', async (request, reply) => {
    const { condition } = request.params

    t.assert.ok(reply.helmet)
    t.assert.notEqual(reply.helmet, null)

    if (condition !== 'frameguard') {
      await reply.helmet({ frameguard: false })
    } else {
      await reply.helmet({ frameguard: true })
    }
    return { message: 'ok' }
  })

  const expected = {
    'x-dns-prefetch-control': 'off',
    'x-download-options': 'noopen',
    'x-content-type-options': 'nosniff',
    'x-xss-protection': '0'
  }

  const maybeExpected = {
    'x-frame-options': 'SAMEORIGIN'
  }

  {
    const response = await fastify.inject({
      method: 'GET',
      path: '/no-frameguard'
    })

    const actualResponseHeaders = {
      'x-dns-prefetch-control': response.headers['x-dns-prefetch-control'],
      'x-download-options': response.headers['x-download-options'],
      'x-content-type-options': response.headers['x-content-type-options'],
      'x-xss-protection': response.headers['x-xss-protection']
    }

    t.assert.equal(response.statusCode, 200)
    t.assert.notDeepStrictEqual(
      response.headers['x-frame-options'],
      maybeExpected['x-frame-options']
    )
    t.assert.deepStrictEqual(actualResponseHeaders, expected)
  }

  const response = await fastify.inject({
    method: 'GET',
    path: '/frameguard'
  })

  const actualResponseHeaders = {
    'x-dns-prefetch-control': response.headers['x-dns-prefetch-control'],
    'x-download-options': response.headers['x-download-options'],
    'x-content-type-options': response.headers['x-content-type-options'],
    'x-xss-protection': response.headers['x-xss-protection']
  }

  t.assert.equal(response.statusCode, 200)
  t.assert.deepStrictEqual(
    response.headers['x-frame-options'],
    maybeExpected['x-frame-options']
  )
  t.assert.deepStrictEqual(actualResponseHeaders, expected)
})

test('It should throw an error when route specific helmet options are of an invalid type', async (t) => {
  t.plan(2)

  const fastify = Fastify()
  await fastify.register(helmet)

  try {
    fastify.get('/', { helmet: 'invalid_options' }, () => {
      return { message: 'ok' }
    })
  } catch (error) {
    t.assert.ok(error)
    t.assert.equal(
      error.message,
      'Unknown value for route helmet configuration'
    )
  }
})

test('It should forward `helmet` reply decorator and route specific errors to `fastify-helmet`', async (t) => {
  t.plan(6)

  const fastify = Fastify()
  await fastify.register(helmet, { global: false })

  fastify.get('/helmet-reply-decorator-error', async (_request, reply) => {
    await reply.helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'", () => 'bad;value']
        }
      }
    })

    return { message: 'ok' }
  })

  fastify.get(
    '/helmet-route-configuration-error',
    {
      helmet: {
        contentSecurityPolicy: {
          directives: {
            defaultSrc: ["'self'", () => 'bad;value']
          }
        }
      }
    },
    async () => {
      return { message: 'ok' }
    }
  )

  const notExpected = {
    'x-dns-prefetch-control': 'off',
    'x-frame-options': 'SAMEORIGIN',
    'x-download-options': 'noopen',
    'x-content-type-options': 'nosniff',
    'x-xss-protection': '0'
  }

  {
    const response = await fastify.inject({
      method: 'GET',
      path: '/helmet-reply-decorator-error'
    })

    const actualResponseHeaders = {
      'x-dns-prefetch-control': response.headers['x-dns-prefetch-control'],
      'x-download-options': response.headers['x-download-options'],
      'x-content-type-options': response.headers['x-content-type-options'],
      'x-xss-protection': response.headers['x-xss-protection']
    }

    t.assert.equal(response.statusCode, 500)
    t.assert.equal(
      JSON.parse(response.payload).message,
      'Content-Security-Policy received an invalid directive value for "default-src"'
    )
    t.assert.notDeepStrictEqual(actualResponseHeaders, notExpected)
  }

  const response = await fastify.inject({
    method: 'GET',
    path: '/helmet-route-configuration-error'
  })

  const actualResponseHeaders = {
    'x-dns-prefetch-control': response.headers['x-dns-prefetch-control'],
    'x-download-options': response.headers['x-download-options'],
    'x-content-type-options': response.headers['x-content-type-options'],
    'x-xss-protection': response.headers['x-xss-protection']
  }

  t.assert.equal(response.statusCode, 500)
  t.assert.equal(
    JSON.parse(response.payload).message,
    'Content-Security-Policy received an invalid directive value for "default-src"'
  )
  t.assert.notDeepStrictEqual(actualResponseHeaders, notExpected)
})

test('It should throw an error when route helmet option is null', async (t) => {
  t.plan(2)

  const fastify = Fastify()
  await fastify.register(helmet)

  try {
    fastify.get('/', { helmet: null }, () => {
      return { message: 'ok' }
    })
  } catch (error) {
    t.assert.ok(error)
    t.assert.equal(
      error.message,
      'Unknown value for route helmet configuration'
    )
  }
})

test('It should reuse precompiled middleware across repeated requests and shared route option objects', async (t) => {
  t.plan(7)

  const fastify = Fastify()
  const directives = {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'"]
  }
  const sharedRouteHelmet = {
    enableCSPNonces: true,
    frameguard: false,
    contentSecurityPolicy: { directives }
  }

  await fastify.register(helmet, { global: false })

  fastify.get('/one', { helmet: sharedRouteHelmet }, (_request, reply) => {
    reply.send(reply.cspNonce)
  })

  fastify.get('/two', { helmet: sharedRouteHelmet }, (_request, reply) => {
    reply.send(reply.cspNonce)
  })

  fastify.get('/manual', async (_request, reply) => {
    await reply.helmet()
    return { ok: true }
  })

  const r1 = await fastify.inject({ method: 'GET', path: '/one' })
  const r2 = await fastify.inject({ method: 'GET', path: '/two' })
  const r3 = await fastify.inject({ method: 'GET', path: '/one' })

  const n1 = r1.json()
  const n2 = r2.json()
  const n3 = r3.json()

  t.assert.notStrictEqual(n1.script, n2.script)
  t.assert.notStrictEqual(n1.script, n3.script)
  t.assert.ok(r1.headers['content-security-policy'].includes(`'nonce-${n1.script}'`))
  t.assert.ok(r2.headers['content-security-policy'].includes(`'nonce-${n2.script}'`))
  t.assert.deepStrictEqual(directives.scriptSrc, ["'self'"])

  const m1 = await fastify.inject({ method: 'GET', path: '/manual' })
  const m2 = await fastify.inject({ method: 'GET', path: '/manual' })
  t.assert.strictEqual(m1.headers['x-frame-options'], 'SAMEORIGIN')
  t.assert.strictEqual(m2.headers['x-frame-options'], 'SAMEORIGIN')
})

test('It should disable CSP header when contentSecurityPolicy is false and enableCSPNonces is true', async (t) => {
  t.plan(4)

  const fastify = Fastify()
  await fastify.register(helmet, {
    enableCSPNonces: true,
    contentSecurityPolicy: false
  })

  fastify.get('/global-no-csp', (_request, reply) => {
    return { nonce: reply.cspNonce }
  })

  fastify.get('/route-no-csp', {
    helmet: {
      enableCSPNonces: true,
      contentSecurityPolicy: false
    }
  }, (_request, reply) => {
    return { nonce: reply.cspNonce }
  })

  const res1 = await fastify.inject({ method: 'GET', path: '/global-no-csp' })
  const res2 = await fastify.inject({ method: 'GET', path: '/route-no-csp' })

  t.assert.strictEqual(res1.headers['content-security-policy'], undefined)
  t.assert.strictEqual(res1.headers['x-frame-options'], 'SAMEORIGIN')
  t.assert.strictEqual(res2.headers['content-security-policy'], undefined)
  t.assert.strictEqual(res2.headers['x-frame-options'], 'SAMEORIGIN')
})

test('It should handle route with config.helmet registered before plugin is loaded', async (t) => {
  t.plan(2)

  const fastify = Fastify()
  fastify.register(helmet)
  fastify.get('/', { config: { helmet: { frameguard: false } } }, async () => 'ok')

  const res = await fastify.inject('/')
  t.assert.strictEqual(res.statusCode, 200)
  t.assert.strictEqual(res.headers['x-frame-options'], undefined)
})
