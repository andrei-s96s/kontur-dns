<script setup lang="ts">
import { LayoutDashboard, ListFilter, ClipboardList, BookOpen, ScrollText, Bell, ArrowUpRight,
  SlidersHorizontal, Globe, ShieldCheck, ArrowRightLeft, Network, Database, Server, ShieldBan,
  CheckCheck, Tags, Rss, HardDrive, Users, Plug, Archive, Search, PanelLeft, Star, CalendarDays,
  Maximize2, Minimize2, UserRound, Columns3, Copy, ChevronDown, History, X, CircleHelp } from '@lucide/vue'
defineProps<{ name: string }>()
const icons:Record<string,typeof Star> = {
  overview:LayoutDashboard,queries:ListFilter,audit:ClipboardList,guide:BookOpen,logs:ScrollText,alerts:Bell,
  upstreams:ArrowUpRight,rules:SlidersHorizontal,geo:Globe,dga:ShieldCheck,forwarding:ArrowRightLeft,
  zones:Network,records:Database,cluster:Server,blacklist:ShieldBan,allowlist:CheckCheck,categories:Tags,
  feeds:Rss,cache:HardDrive,access:Users,integrations:Plug,backups:Archive,storage:Database,'dns-client':Search,
  collapse:PanelLeft,star:Star,calendar:CalendarDays,expand:Maximize2,shrink:Minimize2,profile:UserRound,
  columns:Columns3,copy:Copy,down:ChevronDown,history:History,close:X,search:Search,
}
</script>
<template><component :is="icons[name] ?? CircleHelp" class="nav-icon" aria-hidden="true" :size="17" :stroke-width="1.75"/></template>
