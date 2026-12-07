/**
 * Phase 0 Security Rules Verification Specification for Vanaja Firestore Rules.
 * Run against Firebase Emulator Suite with @firebase/rules-unit-testing to assert
 * all 12 adversarial "Dirty Dozen" payloads return PERMISSION_DENIED.
 */

export interface DirtyDozenCase {
  id: number;
  name: string;
  path: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  expected: 'PERMISSION_DENIED';
  rationale: string;
}

export const DIRTY_DOZEN_TESTS: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Shadow Role Escalation on User Profile',
    path: '/users/u1',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'keys().hasOnly() blocks shadow fields like role and isAdmin.',
  },
  {
    id: 2,
    name: 'Cross-User PII Read',
    path: '/users/u1',
    operation: 'get',
    expected: 'PERMISSION_DENIED',
    rationale: 'User profile reads require isOwner(userId) || isAdmin().',
  },
  {
    id: 3,
    name: 'Blanket Orders List Scrape',
    path: '/orders',
    operation: 'list',
    expected: 'PERMISSION_DENIED',
    rationale: 'allow list requires isAdmin() || resource.data.userId == request.auth.uid.',
  },
  {
    id: 4,
    name: 'Order Identity Spoofing',
    path: '/orders/ord_spoof',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'isValidOrder checks incoming().userId == request.auth.uid.',
  },
  {
    id: 5,
    name: 'Order Status Shortcutting on Create',
    path: '/orders/ord_shortcut',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'Customer order creation enforces incoming().status == "Pending".',
  },
  {
    id: 6,
    name: 'Order Total Tampering After Create',
    path: '/orders/ord_existing',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    rationale: 'Customer update branch restricts affectedKeys().hasOnly(["status", "updatedAt"]).',
  },
  {
    id: 7,
    name: 'Terminal State Re-opening',
    path: '/orders/ord_delivered',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    rationale: 'Customer cancellation requires existing().status == "Pending".',
  },
  {
    id: 8,
    name: 'Client Timestamp Forgery',
    path: '/reservations/res_forged',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'Enforces incoming().createdAt == request.time && incoming().updatedAt == request.time.',
  },
  {
    id: 9,
    name: 'Path ID Poisoning',
    path: '/orders/bad$id*poison',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'isValidId() enforces ^[a-zA-Z0-9_-]+$ and length <= 128.',
  },
  {
    id: 10,
    name: 'Unbounded Array or Oversized String',
    path: '/orders/ord_huge',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'isValidOrder bounds items.size() <= 30 and deliveryAddress.size() <= 300.',
  },
  {
    id: 11,
    name: 'Unverified Admin Email Spoof',
    path: '/menuItems/item_1',
    operation: 'delete',
    expected: 'PERMISSION_DENIED',
    rationale: 'isAdmin() strictly requires request.auth.token.email_verified == true.',
  },
  {
    id: 12,
    name: 'Orphaned Address Subcollection Write',
    path: '/users/u1/addresses/addr_1',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    rationale: 'Master Gate checks exists(/databases/$(database)/documents/users/$(userId)).',
  },
];
