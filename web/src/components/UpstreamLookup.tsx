import { useNavigate } from '@tanstack/react-router'

import { useRefreshPackage } from '~/queries/usePackageDetail'
import { Button, Code } from '~/components/ui'

/**
 * Asks the upstream for the package a search did not find among the cached
 * ones, by its exact name, and opens its page. Any reader may, as a client's
 * install does the same. Remount it (`key`) for another name.
 */
export function UpstreamLookup({ repo, name }: { repo: string; name: string }) {
  const navigate = useNavigate()
  const lookup = useRefreshPackage(repo, name)
  return (
    <span className="inline-flex flex-wrap items-center gap-x-4 gap-y-2">
      <Button
        size="sm"
        icon="Search"
        disabled={lookup.isPending}
        onClick={() =>
          lookup.mutate(undefined, {
            onSuccess: (found) =>
              void navigate({ to: '/packages/$repo/$id', params: { repo, id: found.id } }),
          })
        }
      >
        {lookup.isPending ? 'Asking the upstream…' : `Look up “${name}” upstream`}
      </Button>
      {lookup.isError && (
        <span role="alert" className="text-ink">
          {lookup.error.status === 404 ? (
            <>
              The upstream has no package named <Code>{name}</Code>.
            </>
          ) : (
            `The upstream could not be asked: ${lookup.error.body || lookup.error.message}`
          )}
        </span>
      )}
    </span>
  )
}
