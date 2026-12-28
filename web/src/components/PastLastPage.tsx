import { Link } from '@tanstack/react-router'

import { EmptyState } from '~/components/EmptyState'

/**
 * The empty state of a `skip` past the last result (an old bookmark, or
 * packages deleted since), with a way back: the repository is not empty, only
 * this page is.
 */
export function PastLastPage({ noun, total }: { noun: string; total: number }) {
  return (
    <EmptyState title={`No ${noun} on this page`} bordered={false}>
      There are {total} {total === 1 ? 'result' : 'results'}, all on earlier pages.{' '}
      <Link
        from="/repos/$repo"
        to="."
        search={(prev) => ({ ...prev, skip: undefined })}
        className="fg-link"
      >
        Back to page 1
      </Link>
    </EmptyState>
  )
}
