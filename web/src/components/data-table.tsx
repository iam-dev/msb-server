import {
  flexRender, getCoreRowModel, getSortedRowModel, useReactTable,
  type ColumnDef, type SortingState,
} from '@tanstack/react-table'
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react'
import { useState } from 'react'
import { Empty } from './ui/display'

export function DataTable<T>({ data, columns, empty, label }: {
  data: T[]; columns: ColumnDef<T>[]; empty: string; label: string
}) {
  const [sorting, setSorting] = useState<SortingState>([])
  const table = useReactTable({
    data, columns, state: { sorting }, onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel(),
  })

  return (
    <div className="table-scroll">
      <table className="data-table" aria-label={label}>
        <thead>{table.getHeaderGroups().map((group) => (
          <tr key={group.id}>{group.headers.map((header) => {
            const sorted = header.column.getIsSorted()
            const render = header.isPlaceholder ? null : flexRender(header.column.columnDef.header, header.getContext())
            const SortIcon = sorted === 'asc' ? ArrowUp : sorted === 'desc' ? ArrowDown : ArrowUpDown
            return <th key={header.id} scope="col" aria-sort={sorted === 'asc' ? 'ascending' : sorted === 'desc' ? 'descending' : undefined}>
              {header.column.getCanSort() ? <button className="table-sort" onClick={header.column.getToggleSortingHandler()}>
                {render}<SortIcon size={12} />
              </button> : render}
            </th>
          })}</tr>
        ))}</thead>
        <tbody>
          {table.getRowModel().rows.map((row) => (
            <tr key={row.id}>{row.getVisibleCells().map((cell) =>
              <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>,
            )}</tr>
          ))}
        </tbody>
      </table>
      {!data.length && <Empty title={empty} />}
    </div>
  )
}
