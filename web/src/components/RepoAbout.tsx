import { Link } from '@tanstack/react-router'

import type { BrowseRepo } from '~/api/packages'
import { contentsOf } from '~/lib/repositories'
import { KindBadge, StatusBadge } from '~/components/ui'

/**
 * What a repository is, in a sentence under its title: published to, a cache
 * of an upstream, or several repositories under one address. The upstream is
 * named to administrators alone (the server tells nobody else).
 */
export function repoDescription(repo: BrowseRepo) {
  const contents = contentsOf(repo.format)
  switch (repo.kind) {
    case 'proxy':
      return (
        <>
          A cache of{' '}
          {repo.upstream ? (
            <span className="font-mono break-all">{repo.upstream}</span>
          ) : (
            'another registry'
          )}
          . It lists the {contents} clients have fetched through it, not everything the
          upstream has.
        </>
      )
    case 'group':
      return `The ${contents} of its members under one address.${
        repo.members?.length ? ' Members are asked in the order below.' : ''
      }`
    default:
      return `Holds the ${contents} published to it.`
  }
}

/**
 * A group's members in the order they are asked, each a link to its own
 * screen: those the user may read, as only they serve this user. `repos` is
 * the list of readable repositories, which has their kinds.
 */
export function GroupMembers({ repo, repos }: { repo: BrowseRepo; repos: BrowseRepo[] }) {
  const members = repo.members ?? []
  if (repo.kind !== 'group' || members.length === 0) return null
  return (
    <ol className="fg-members" aria-label="Members, in the order they are asked">
      {members.map((name, i) => {
        const member = repos.find((r) => r.name === name)
        return (
          <li key={name} className="fg-member">
            <span className="fg-member-order" aria-hidden="true">
              {i + 1}
            </span>
            <Link to="/repos/$repo" params={{ repo: name }} className="fg-link-strong">
              {name}
            </Link>
            {member && <KindBadge kind={member.kind} />}
            {member?.online === false && <StatusBadge>offline</StatusBadge>}
          </li>
        )
      })}
    </ol>
  )
}
