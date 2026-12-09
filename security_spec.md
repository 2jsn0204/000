# Firestore Security Specification (`lost_items`)

## 1. Data Invariants
1. Every document in `/lost_items/{itemId}` MUST be owned by an authenticated, email-verified user (`ownerId == request.auth.uid` and `request.auth.token.email_verified == true`).
2. `itemId` MUST match `^[a-zA-Z0-9_\-]+$` and be at most 128 characters.
3. Newly created items MUST begin with `status == "보관중"`.
4. `itemName` (1..100 chars), `category` (1..40 chars), and `foundLocation` (1..100 chars) are required non-empty strings.
5. `createdAt` and `updatedAt` MUST match server `request.time` on creation; `createdAt` and `ownerId` are immutable on update.
6. Updates are only permitted to transition `status` from `"보관중"` to `"반환 완료"` with `updatedAt == request.time` (`affectedKeys().hasOnly(['status', 'updatedAt'])`). Once `"반환 완료"`, the record is terminally locked against further updates.
7. List queries MUST scope to `resource.data.ownerId == request.auth.uid`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. Unauthenticated create/read on `/lost_items/item1`. -> Expect `PERMISSION_DENIED`.
2. Unverified email (`email_verified: false`) create on `/lost_items/item1`. -> Expect `PERMISSION_DENIED`.
3. Identity spoofing: `ownerId` set to another user's UID on create. -> Expect `PERMISSION_DENIED`.
4. Shadow field injection: adding `isAdmin: true` or `extra: "x"` on create. -> Expect `PERMISSION_DENIED`.
5. Invalid initial status: creating with `status: "반환 완료"` instead of `"보관중"`. -> Expect `PERMISSION_DENIED`.
6. Empty or oversized `itemName` (`""` or 101+ chars). -> Expect `PERMISSION_DENIED`.
7. Oversized `category` (41+ chars) or `foundLocation` (101+ chars). -> Expect `PERMISSION_DENIED`.
8. Client-forged timestamps (`createdAt` or `updatedAt` != `request.time`). -> Expect `PERMISSION_DENIED`.
9. Malicious document ID containing invalid characters or length > 128. -> Expect `PERMISSION_DENIED`.
10. Cross-user read/list/update/delete by non-owner authenticated user. -> Expect `PERMISSION_DENIED`.
11. Unauthorized field mutation during update (modifying `itemName`, `ownerId`, or `createdAt`). -> Expect `PERMISSION_DENIED`.
12. Terminal state bypass: updating an item whose `status` is already `"반환 완료"`. -> Expect `PERMISSION_DENIED`.
