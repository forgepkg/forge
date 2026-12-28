import { keepPreviousData, useQuery } from '@tanstack/react-query'

import type { ApiError } from '~/lib/httpClient'
import { fetchCachedPackageFiles, pkgKeys, type CachedPackageFiles } from '~/api/packages'

/** The `.deb` files an apt proxy has cached (`GET /browse/cached-files`). */
export function useCachedPackageFiles(repo: string, q: string, skip: number, take: number) {
  return useQuery<CachedPackageFiles, ApiError>({
    queryKey: pkgKeys.files(repo, q, skip),
    queryFn: ({ signal }) =>
      fetchCachedPackageFiles({ repo, q, suffix: '.deb', skip, take }, signal),
    placeholderData: keepPreviousData,
  })
}
