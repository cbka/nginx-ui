import { AxiosError } from 'axios'
import { describe, expect, mock, test } from 'bun:test'
import { computed, effectScope, nextTick, reactive, ref, toValue, watch } from 'vue'

Object.assign(globalThis, {
  computed,
  reactive,
  ref,
  toValue,
  watch,
})
let lookup: () => Promise<{ ca_dir: string }>
const getItem = mock(() => lookup())
mock.module('../src/api/acme_user', () => ({
  default: { getItem },
}))
mock.module('../src/api/settings', () => ({
  default: {
    get: () => Promise.resolve({
      cert: { ca_dir: '' },
    }),
  },
}))
mock.module('../src/gettext', () => ({
  default: { current: 'en' },
}))
mock.module('../src/views/certificate/certAdvisory', () => ({
  formatAdvisoryDate: (date: string) => date,
}))
const { useMustStapleSupport } = await import('../src/composables/useMustStapleSupport')

function httpFailure(status: number) {
  const error = new AxiosError('lookup failed')
  error.response = { status } as NonNullable<AxiosError['response']>
  return error
}

async function settle() {
  await Promise.resolve()
  await Promise.resolve()
  await nextTick()
}

function fixture() {
  const scope = effectScope()
  const id = ref(7)
  const mustStaple = ref(true)
  const support = scope.run(() => {
    const support = useMustStapleSupport(id)
    // Same state transition used by the issuance forms.
    watch([support.isSupported, mustStaple], ([supported, enabled]) => {
      if (!supported && enabled)
        mustStaple.value = false
    }, { immediate: true })
    return support
  })!
  return { scope, id, mustStaple, support }
}

describe('Must-Staple CA lookup failures', () => {
  for (const [name, error] of [
    [
      'network failure',
      new AxiosError('Network Error'),
    ],
    [
      'server failure',
      httpFailure(500),
    ],
    [
      'unauthorized',
      httpFailure(401),
    ],
    [
      'forbidden',
      httpFailure(403),
    ],
  ] as const) {
    test(`${name} does not infer a CA or clear the form`, async () => {
      lookup = () => Promise.reject(error)
      const f = fixture()
      try {
        await settle()
        expect(f.support.caDir.value).toBeUndefined()
        expect(f.support.isSupported.value).toBe(true)
        expect(f.mustStaple.value).toBe(true)
        // The failure is not cached as an empty CA: selecting again can recover.
        f.id.value = 8
        await settle()
        lookup = () => Promise.resolve({ ca_dir: 'https://acme.zerossl.com/v2/DV90' })
        f.id.value = 7
        await settle()
        expect(f.support.caDir.value).toBe('https://acme.zerossl.com/v2/DV90')
        expect(f.mustStaple.value).toBe(true)
      }
      finally {
        f.scope.stop()
      }
    })
  }

  test('confirmed missing user falls back to the default CA', async () => {
    lookup = () => Promise.reject(httpFailure(404))
    const f = fixture()
    try {
      await settle()
      expect(f.support.caDir.value).toBe('https://acme-v02.api.letsencrypt.org/directory')
      expect(f.support.isSupported.value).toBe(false)
      expect(f.mustStaple.value).toBe(false)
    }
    finally {
      f.scope.stop()
    }
  })
})
