/**
 * Main navigation component for SentrySearch
 */

'use client';

import React, { useEffect, useRef, useState } from 'react';
import Image from 'next/image';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useAuth } from '@/contexts/auth-context';
import {
  PlusIcon,
  Bars3Icon,
  XMarkIcon,
  UserIcon,
  ArrowRightOnRectangleIcon,
  Cog6ToothIcon,
} from '@heroicons/react/24/outline';
import { cn } from '@/lib/utils';
import { ThemeToggle } from '@/components/theme-toggle';

const navigation = [
  { name: 'Briefing', href: '/dashboard' },
  { name: 'Reports', href: '/reports' },
  { name: 'Analytics', href: '/analytics' },
  { name: 'Export', href: '/export' },
];

function navLinkClass(isActive: boolean, mobile = false): string {
  return cn(
    mobile
      ? 'flex min-h-11 items-center rounded-md border px-3 text-base font-medium transition-colors'
      : 'tactile-press inline-flex shrink-0 items-center rounded-md border px-3 py-1.5 text-sm font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]',
    isActive
      ? 'border-[var(--border-strong)] bg-[var(--surface-2)] text-zinc-950'
      : 'border-transparent text-zinc-600 hover:bg-[var(--surface-2)]/70 hover:text-zinc-950',
  );
}

function isRouteActive(pathname: string | null | undefined, href: string): boolean {
  if (!pathname) {
    return false;
  }
  return pathname === href || (href === '/reports' && pathname.startsWith('/reports/'));
}

export function isPublicEntryRoute(pathname?: string | null): boolean {
  if (!pathname) {
    return false;
  }
  return (
    pathname === '/' ||
    pathname === '/sample' ||
    pathname === '/sandbox' ||
    pathname.startsWith('/auth/')
  );
}

export function NavigationSessionActions({
  loading,
  userLabel,
  onSignOut,
  publicEntry = false,
}: {
  loading: boolean;
  userLabel?: string | null;
  onSignOut: () => void;
  publicEntry?: boolean;
}) {
  if (loading) {
    if (!publicEntry) {
      return (
        <div
          className="h-9 w-36 animate-pulse rounded-md bg-[var(--surface-2)]"
          role="status"
          aria-label="Resolving account session"
        />
      );
    }
  }
  if (!userLabel) {
    return (
      <div className="flex items-center gap-2">
        <Link
          href="/auth/signin"
          className="rounded-md px-3 py-1.5 text-sm font-medium text-zinc-700 transition-colors hover:bg-[var(--surface-2)] hover:text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
        >
          Sign in
        </Link>
        <Link
          href="/auth/signup"
          className="rounded-md border border-[var(--border-strong)] bg-[var(--surface-1)] px-3 py-1.5 text-sm font-medium text-zinc-950 transition-colors hover:bg-[var(--surface-2)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
        >
          Sign up
        </Link>
      </div>
    );
  }
  return (
    <>
      <Link
        href="/settings"
        aria-label="Account access"
        className="rounded-md p-2 text-zinc-500 transition-colors hover:bg-[var(--surface-2)] hover:text-zinc-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
        title="Account access"
      >
        <Cog6ToothIcon className="h-5 w-5" />
      </Link>
      <div className="flex min-w-0 items-center space-x-2">
        <div className="hidden min-w-0 items-center space-x-1.5 xl:flex">
          <UserIcon className="h-5 w-5 shrink-0 text-zinc-400" />
          <span className="max-w-[10rem] truncate text-sm text-zinc-700">{userLabel}</span>
        </div>
        <button
          onClick={onSignOut}
          aria-label="Sign out"
          className="rounded-md p-2 text-zinc-500 transition-colors hover:bg-[var(--surface-2)] hover:text-zinc-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
          title="Sign out"
        >
          <ArrowRightOnRectangleIcon className="h-5 w-5" />
        </button>
      </div>
    </>
  );
}

export function Navigation({
  initialMobileMenuOpen = false,
}: {
  initialMobileMenuOpen?: boolean;
} = {}) {
  const pathname = usePathname();
  const [menuState, setMenuState] = useState<{ open: boolean; pathname: string | null }>({
    open: initialMobileMenuOpen,
    pathname,
  });
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const { user, loading, signOut } = useAuth();

  const mobileMenuOpen = menuState.open && menuState.pathname === pathname;
  const setMobileMenuOpen = (open: boolean) => {
    setMenuState({ open, pathname });
  };

  useEffect(() => {
    if (!mobileMenuOpen) {
      return;
    }

    const desktopMedia = window.matchMedia('(min-width: 1024px)');

    const handleMediaChange = (event: MediaQueryListEvent) => {
      if (event.matches) {
        setMenuState((prev) => (prev.open ? { open: false, pathname: prev.pathname } : prev));
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (
        event.defaultPrevented ||
        event.isComposing ||
        event.keyCode === 229 ||
        desktopMedia.matches
      ) {
        return;
      }
      if (event.key === 'Escape') {
        event.preventDefault();
        setMenuState((prev) => ({ open: false, pathname: prev.pathname }));
        menuButtonRef.current?.focus();
      }
    };

    desktopMedia.addEventListener('change', handleMediaChange);
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      desktopMedia.removeEventListener('change', handleMediaChange);
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [mobileMenuOpen]);

  const isPublicRoute = isPublicEntryRoute(pathname);
  const userLabel = user?.user_metadata?.name || user?.email || null;
  const showSessionLoading = loading && !isPublicRoute;

  // App navigation is only meaningful once signed in.
  const showWorkspaceActions = !loading && Boolean(user);
  const allNavigation = showWorkspaceActions ? navigation : [];
  const homeHref = user
    ? '/dashboard'
    : showSessionLoading
      ? pathname || '/dashboard'
      : '/';

  return (
    <nav className="border-b border-[var(--border)] bg-[var(--surface-1)]">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8">
        <div className="flex h-14 justify-between gap-4">
          {/* Logo and main navigation */}
          <div className="flex min-w-0 items-center">
            {/* Logo */}
            <div className="flex flex-shrink-0 items-center">
              <Link
                href={homeHref}
                onClick={() => setMobileMenuOpen(false)}
                className="flex items-center space-x-2 rounded-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
              >
                <Image
                  src="/icon.svg"
                  alt=""
                  width={32}
                  height={32}
                  priority
                />
                <span className="font-display text-lg font-medium tracking-tight text-zinc-950">
                  SentrySearch
                </span>
              </Link>
            </div>

            {/* Desktop navigation */}
            <div className="hidden lg:ml-6 lg:flex lg:items-center lg:gap-1">
              {allNavigation.map((item) => {
                const isActive = isRouteActive(pathname, item.href);
                return (
                  <Link
                    key={item.name}
                    href={item.href}
                    aria-current={isActive ? 'page' : undefined}
                    className={navLinkClass(isActive)}
                  >
                    {item.name}
                  </Link>
                );
              })}
            </div>
          </div>

          {/* Mobile & tablet menu button */}
          <div className="flex items-center gap-1 lg:hidden">
            <ThemeToggle />
            <button
              ref={menuButtonRef}
              type="button"
              aria-expanded={mobileMenuOpen}
              aria-controls="mobile-navigation"
              className="inline-flex h-10 w-10 items-center justify-center rounded-md text-zinc-600 hover:bg-[var(--surface-2)] hover:text-zinc-950 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]"
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
            >
              <span className="sr-only">{mobileMenuOpen ? 'Close main menu' : 'Open main menu'}</span>
              {mobileMenuOpen ? (
                <XMarkIcon className="block h-5 w-5" />
              ) : (
                <Bars3Icon className="block h-5 w-5" />
              )}
            </button>
          </div>

          {/* Desktop right side */}
          <div className="hidden shrink-0 lg:flex lg:items-center lg:space-x-2.5">
            {showWorkspaceActions && (
              <Link
                href="/generate"
                aria-current={pathname === '/generate' ? 'page' : undefined}
                className={cn(
                  'tactile-press inline-flex h-9 shrink-0 items-center gap-1.5 rounded-md border px-3 text-sm font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)] focus-visible:ring-offset-2',
                  pathname === '/generate'
                    ? 'border-[var(--accent-warm)] bg-zinc-950 text-[var(--surface-0)]'
                    : 'border-transparent bg-zinc-950 text-[var(--surface-0)] hover:bg-zinc-800'
                )}
              >
                <PlusIcon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Generate</span>
              </Link>
            )}
            <ThemeToggle />
            <NavigationSessionActions
              loading={loading}
              userLabel={userLabel}
              publicEntry={isPublicRoute}
              onSignOut={() => signOut()}
            />
          </div>
        </div>
      </div>

      {/* Mobile & tablet menu */}
      {mobileMenuOpen && (
        <div id="mobile-navigation" className="border-t border-[var(--border)] bg-[var(--surface-1)] lg:hidden">
          <div className="space-y-1 px-4 py-3 sm:px-6">
            {showWorkspaceActions && (
              <Link
                href="/generate"
                aria-current={pathname === '/generate' ? 'page' : undefined}
                className={cn(
                  'tactile-press mb-2 flex min-h-11 items-center justify-center gap-2 rounded-md border px-4 text-base font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-warm)]',
                  pathname === '/generate'
                    ? 'border-[var(--accent-warm)] bg-zinc-950 text-[var(--surface-0)] ring-1 ring-[var(--accent-warm)]'
                    : 'border-transparent bg-zinc-950 text-[var(--surface-0)] hover:bg-zinc-800'
                )}
                onClick={() => setMobileMenuOpen(false)}
              >
                <PlusIcon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Generate</span>
              </Link>
            )}

            {allNavigation.map((item) => {
              const isActive = isRouteActive(pathname, item.href);
              return (
                <Link
                  key={item.name}
                  href={item.href}
                  aria-current={isActive ? 'page' : undefined}
                  className={navLinkClass(isActive, true)}
                  onClick={() => setMobileMenuOpen(false)}
                >
                  {item.name}
                </Link>
              );
            })}

            {!showSessionLoading && userLabel && (
              <div className="mt-2 space-y-1 border-t border-[var(--border)] pt-2">
                <Link
                  href="/settings"
                  className="flex min-h-11 items-center gap-3 rounded-md px-3 text-base font-medium text-zinc-700 hover:bg-[var(--surface-2)]/70"
                  onClick={() => setMobileMenuOpen(false)}
                >
                  <Cog6ToothIcon className="h-5 w-5" aria-hidden="true" />
                  Account access
                </Link>
                <button
                  type="button"
                  className="flex min-h-11 w-full items-center gap-3 rounded-md px-3 text-left text-base font-medium text-zinc-700 hover:bg-[var(--surface-2)]/70"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    signOut();
                  }}
                >
                  <ArrowRightOnRectangleIcon className="h-5 w-5" aria-hidden="true" />
                  Sign out
                </button>
              </div>
            )}

            {!showSessionLoading && !userLabel && (
              <div className="flex items-center gap-2 pt-1">
                <Link
                  href="/auth/signin"
                  className="inline-flex min-h-11 flex-1 items-center justify-center rounded-md border border-[var(--border-strong)] px-3 text-sm font-medium text-zinc-800 hover:bg-[var(--surface-2)]"
                  onClick={() => setMobileMenuOpen(false)}
                >
                  Sign in
                </Link>
                <Link
                  href="/auth/signup"
                  className="inline-flex min-h-11 flex-1 items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--surface-2)] px-3 text-sm font-medium text-zinc-950 hover:bg-[var(--surface-2)]/80"
                  onClick={() => setMobileMenuOpen(false)}
                >
                  Sign up
                </Link>
              </div>
            )}
            {showSessionLoading && (
              <div className="pt-2" role="status" aria-label="Resolving account session">
                <div className="h-11 animate-pulse rounded-md bg-[var(--surface-2)]" />
              </div>
            )}
          </div>
        </div>
      )}
    </nav>
  );
}
