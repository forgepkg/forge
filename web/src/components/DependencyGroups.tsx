import { Link } from '@tanstack/react-router'

import type { DetailDependencyGroup } from '~/api/packages'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '~/components/ui'

/**
 * The dependencies of one version of a package, per target framework, as one
 * table. Each dependency links to its own package within the same repository
 * (the most useful default; cross-repo resolution is not modeled in the
 * browse API).
 */
export function DependencyGroups({
  repo,
  groups,
  caption,
  npm = false,
}: {
  repo: string
  /** The version's dependency groups, as the detail API returns them. */
  groups: DetailDependencyGroup[]
  caption?: string
  /**
   * An npm package's: the groups are dependency kinds, and package names are
   * exact (NuGet ids are linked in lower case).
   */
  npm?: boolean
}) {
  const kind = npm ? 'Kind' : 'Target framework'
  return (
    <Table caption={caption} stack>
      <TableHead>
        <TableHeader>Package</TableHeader>
        <TableHeader width="200px">Version range</TableHeader>
        <TableHeader width="200px">{kind}</TableHeader>
      </TableHead>
      <TableBody>
        {groups.flatMap((group, gi) => {
          const framework = <span className="fg-mono">{group.target_framework ?? 'Any framework'}</span>
          if (group.dependencies.length === 0) {
            return [
              <TableRow key={gi}>
                <TableCell colSpan={2}>No dependencies.</TableCell>
                <TableCell label={kind}>{framework}</TableCell>
              </TableRow>,
            ]
          }
          return group.dependencies.map((dep) => (
            <TableRow key={`${gi}-${dep.id}`}>
              <TableCell lead>
                <Link
                  to="/packages/$repo/$id"
                  params={{ repo, id: npm ? dep.id : dep.id.toLowerCase() }}
                  className="fg-link-strong"
                >
                  {dep.id}
                </Link>
              </TableCell>
              <TableCell label="Version range">
                {dep.range && <span className="fg-mono">{dep.range}</span>}
              </TableCell>
              <TableCell label={kind}>{framework}</TableCell>
            </TableRow>
          ))
        })}
      </TableBody>
    </Table>
  )
}
