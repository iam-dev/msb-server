import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs))
export const number = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 })

export function memory(mb: number) {
  return mb >= 1024 ? number.format(mb / 1024) + ' GB' : number.format(mb) + ' MB'
}

export function bytes(size: number) {
  if (size >= 1024 * 1024) return memory(size / (1024 * 1024))
  return size >= 1024 ? number.format(size / 1024) + ' KB' : number.format(size) + ' B'
}

export function dateTime(value?: string | number) {
  if (value === undefined || value === '') return '—'
  const time = typeof value === 'number' && value < 1e12 ? value * 1000 : value
  const date = new Date(time)
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString()
}

export const splitList = (value: string) => value.split(',').map((item) => item.trim()).filter(Boolean)
