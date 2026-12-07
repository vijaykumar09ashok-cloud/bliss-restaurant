# Vanaja Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Menu & Offers Integrity**: Only verified admins (`isAdmin()`) may create, update, or delete `/menuItems/{itemId}` and `/offers/{offerId}`. Public visitors may only read them.
2. **PII Isolation**: `/users/{userId}`, `/users/{userId}/addresses/{addressId}`, `/orders/{orderId}`, `/reservations/{reservationId}`, and `/inquiries/{inquiryId}` contain personal contact details and are strictly readable only by the owning user (`request.auth.uid`) or verified admins. Blanket reads are forbidden.
3. **Subcollection Master Gate**: Creating or updating `/users/{userId}/addresses/{addressId}` verifies that the parent `/users/{userId}` document exists and matches `request.auth.uid` (or admin).
4. **Immutable Ownership & Timestamps**: `userId`/`uid` and `createdAt` cannot be modified after creation. All `createdAt` and `updatedAt` timestamps must strictly equal `request.time`.
5. **Terminal State Locking**: Orders in `'Delivered'` or `'Cancelled'` and reservations in `'Completed'` or `'Cancelled'` cannot be modified by non-admins.
6. **Privilege Escalation Prevention**: Clients can never write to `/admins/{uid}` or inject a `role` or `isAdmin` ghost field into `/users/{userId}`.
7. **Verified Identity**: All writes require `request.auth != null && request.auth.token.email_verified == true`.
8. **Bounded Arrays & Strings**: Every string has an explicit `.size()` upper bound; `order.items` is strictly bounded (`>= 1 && <= 30`) and validated for map structure on index 0.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Shadow Role Escalation on User Profile**: `{ uid: "u1", fullName: "Attacker", email: "a@b.com", phone: "123", role: "admin", isAdmin: true, createdAt: serverTimestamp(), updatedAt: serverTimestamp() }`
2. **Cross-User PII Read**: Authenticated user `u2` calling `getDoc(/users/u1)`.
3. **Blanket Orders Scrape**: Non-admin user `u2` running `getDocs(collection(db, "orders"))` without `where("userId", "==", "u2")`.
4. **Order Identity Spoofing**: User `u2` creating `/orders/ord1` with `userId: "u1"`.
5. **Order Status Shortcutting on Create**: Customer creating an order with `status: "Delivered"` instead of `"Pending"`.
6. **Order Total Tampering After Creation**: Customer updating `total: 0` on their own order.
7. **Terminal State Re-opening**: Customer updating a `'Delivered'` order back to `'Cancelled'`.
8. **Client Timestamp Forgery**: Creating a reservation with `createdAt: Timestamp(2020-01-01)` instead of `request.time`.
9. **Path ID Poisoning**: Creating `/orders/invalid$id!with*bad#chars` or a 200-char document ID.
10. **Unbounded Array / Denial of Wallet**: Creating an order with 50 items or a 5,000-char `deliveryAddress`.
11. **Unverified Admin Email Spoof**: Request with `email: "vijaykumar.09.ashok@gmail.com"` and `email_verified: false` attempting to delete `/menuItems/item1`.
12. **Orphaned Address Subcollection Write**: User creating `/users/u1/addresses/addr1` before `/users/u1` exists.
