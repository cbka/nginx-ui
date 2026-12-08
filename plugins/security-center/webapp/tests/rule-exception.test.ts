import type { SecurityEvent } from '../src/api/security_center'
import { describe, expect, test } from 'bun:test'
import { exceptionCollection, exceptionFromEvent, exceptionTarget, selectExceptionCollection, validException } from '../src/views/sitePolicy'

const event: SecurityEvent = {
  timestamp: '',
  source: 'modsecurity',
  vhost: 'example.test',
  node: 'peer-1',
  event_id: 'event-1',
  message: '',
  rule_id: 942100,
  path: '/login?return=%2F',
  parameter: 'REQUEST_COOKIES:AspNetCore.Cookies',
}

describe('scoped ModSecurity exception targets', () => {
  test('cookie event retains collection, exact name and query-free path', () => {
    const draft = exceptionFromEvent(event)
    expect(draft).toEqual({
      rule_id: 942100,
      path: '/login',
      collection: 'REQUEST_COOKIES',
      parameter: 'AspNetCore.Cookies',
    })
    expect(validException(draft)).toBe(true)
    expect(exceptionTarget(draft)).toBe('REQUEST_COOKIES:AspNetCore.Cookies')
    expect(validException({ ...draft, path: '' })).toBe(true)
    const leadingDot = exceptionFromEvent({ ...event, parameter: 'REQUEST_COOKIES:.AspNetCore.Cookies' })
    expect(validException(leadingDot)).toBe(true)
    expect(exceptionTarget(leadingDot)).toBe('REQUEST_COOKIES:.AspNetCore.Cookies')
  })

  test('ARGS events and saved legacy exceptions keep their original meaning', () => {
    const draft = exceptionFromEvent({ ...event, parameter: 'ARGS:q' })
    expect(draft.collection).toBe('ARGS')
    expect(exceptionTarget(draft)).toBe('ARGS:q')
    const legacy = { rule_id: 942100, parameter: 'q' }
    expect(validException(legacy)).toBe(true)
    expect(exceptionCollection(legacy)).toBe('ARGS')
    expect(exceptionTarget(legacy)).toBe('ARGS:q')
    expect(legacy).toEqual({ rule_id: 942100, parameter: 'q' })
    expect(validException({ rule_id: 942100, path: '/login' })).toBe(true)
  })

  test('unknown, unprefixed and missing event targets never become broader valid drafts', () => {
    for (const parameter of [
      'REQUEST_HEADERS:Cookie',
      'q',
      '',
      undefined,
    ]) {
      const draft = exceptionFromEvent({ ...event, parameter })
      expect(validException(draft)).toBe(false)
      expect(draft.rule_id).toBe(942100)
      expect(draft.path).toBe('/login')
      expect(exceptionTarget(draft)).toBeUndefined()
    }
  })

  test('explicit collections require a name and reject pasted prefixes or rule syntax', () => {
    for (const collection of ['ARGS', 'REQUEST_COOKIES']) {
      expect(validException({ rule_id: 942100, collection, path: '/login' })).toBe(false)
      for (const parameter of [
        'REQUEST_COOKIES:AspNetCore.Cookies',
        'ARGS:q',
        '*',
        '/regex/',
        'q;ctl:ruleEngine=Off',
        'q\nSecRuleEngine Off',
      ]) {
        expect(validException({
          rule_id: 942100,
          collection,
          parameter,
          path: '/login',
        })).toBe(false)
      }
    }
    expect(validException({ rule_id: 942100, collection: 'REQUEST_HEADERS', parameter: 'Cookie' })).toBe(false)
  })

  test('only an explicit whole-rule choice clears the name and still requires an exact path', () => {
    const draft = exceptionFromEvent(event)
    selectExceptionCollection(draft, 'ARGS')
    expect(draft.parameter).toBe('AspNetCore.Cookies')
    expect(exceptionTarget(draft)).toBe('ARGS:AspNetCore.Cookies')
    selectExceptionCollection(draft, '')
    expect(draft.parameter).toBeUndefined()
    expect(validException(draft)).toBe(true)
    expect(exceptionTarget(draft)).toBeUndefined()
    draft.path = ''
    expect(validException(draft)).toBe(false)
  })
})
