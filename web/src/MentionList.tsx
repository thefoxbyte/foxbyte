// SPDX-License-Identifier: AGPL-3.0-or-later
import type { ErasureMention } from './api'

// Where text mentions a person, by row key, never by what it says (point 4.3).
export function MentionList({ mentions }: { mentions: ErasureMention[] }) {
  return (
    <ul style={{ fontSize: 13 }}>
      {mentions.map(m => (
        <li key={`${m.schema}.${m.table}.${m.column}.${m.path ?? ''}`}>
          <code>{m.schema}.{m.table}.{m.column}{m.path ? ` ${m.path}` : ''}</code>:{' '}
          {m.note ? m.note : (
            <>
              {m.rows} row(s)
              {(m.keys ?? []).length > 0 && <>, {(m.keyColumns ?? []).join(', ')} {(m.keys ?? []).map(k => k.join('/')).join(', ')}</>}
              {m.rows > (m.keys ?? []).length && (m.keys ?? []).length > 0 && <> and {m.rows - (m.keys ?? []).length} more</>}
              {(m.rebuild ?? []).length > 0 && <>; edited, build again from it: <code>{m.rebuild!.join(', ')}</code></>}
            </>
          )}
        </li>
      ))}
    </ul>
  )
}
