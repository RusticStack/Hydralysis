
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */
/* WARNING: Removing unreachable block (ram,0x00014000b5dc) */
/* WARNING: Removing unreachable block (ram,0x00014000b5d5) */
/* WARNING: Removing unreachable block (ram,0x00014000b5ce) */
/* WARNING: Removing unreachable block (ram,0x00014000b5c7) */
/* WARNING: Removing unreachable block (ram,0x00014000b5c0) */
/* WARNING: Removing unreachable block (ram,0x00014000b5b9) */
/* WARNING: Removing unreachable block (ram,0x00014000b5b2) */
/* WARNING: Removing unreachable block (ram,0x00014000b5ab) */
/* WARNING: Removing unreachable block (ram,0x00014000b5a4) */
/* WARNING: Removing unreachable block (ram,0x00014000b59d) */
/* WARNING: Removing unreachable block (ram,0x00014000b596) */
/* WARNING: Removing unreachable block (ram,0x00014000b58f) */
/* WARNING: Removing unreachable block (ram,0x00014000b588) */
/* WARNING: Removing unreachable block (ram,0x00014000b581) */
/* WARNING: Removing unreachable block (ram,0x00014000b57a) */
/* WARNING: Removing unreachable block (ram,0x00014000b43d) */
/* WARNING: Removing unreachable block (ram,0x00014000b44c) */
/* WARNING: Removing unreachable block (ram,0x00014000b45b) */
/* WARNING: Removing unreachable block (ram,0x00014000b46a) */
/* WARNING: Removing unreachable block (ram,0x00014000b479) */
/* WARNING: Removing unreachable block (ram,0x00014000b485) */
/* WARNING: Removing unreachable block (ram,0x00014000b491) */
/* WARNING: Removing unreachable block (ram,0x00014000b49d) */
/* WARNING: Removing unreachable block (ram,0x00014000b4a9) */
/* WARNING: Removing unreachable block (ram,0x00014000b4b5) */
/* WARNING: Removing unreachable block (ram,0x00014000b4c1) */
/* WARNING: Removing unreachable block (ram,0x00014000b4cd) */
/* WARNING: Removing unreachable block (ram,0x00014000b4d9) */
/* WARNING: Removing unreachable block (ram,0x00014000b4e5) */
/* WARNING: Removing unreachable block (ram,0x00014000b4f1) */

byte * FUN_14000b340(byte *param_1,byte *param_2)

{
  byte *pbVar1;
  byte bVar2;
  uint uVar3;
  ushort uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 (*pauVar20) [16];
  ulonglong uVar21;
  undefined1 auVar22 [16];
  longlong lVar25;
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  byte abStack_38 [48];
  
  uVar21 = (ulonglong)((uint)param_2 & 0xf);
  pauVar20 = (undefined1 (*) [16])(param_2 + -uVar21);
  auVar33 = *pauVar20;
  switch(uVar21) {
  case 1:
    auVar33 = auVar33 >> 8;
    break;
  case 2:
    auVar33 = auVar33 >> 0x10;
    break;
  case 3:
    auVar33 = auVar33 >> 0x18;
    break;
  case 4:
    auVar33 = auVar33 >> 0x20;
    break;
  case 5:
    auVar33 = auVar33 >> 0x28;
    break;
  case 6:
    auVar33 = auVar33 >> 0x30;
    break;
  case 7:
    auVar33 = auVar33 >> 0x38;
    break;
  case 8:
    auVar33 = auVar33 >> 0x40;
    break;
  case 9:
    auVar33 = auVar33 >> 0x48;
    break;
  case 10:
    auVar33 = auVar33 >> 0x50;
    break;
  case 0xb:
    auVar33 = auVar33 >> 0x58;
    break;
  case 0xc:
    auVar33 = auVar33 >> 0x60;
    break;
  case 0xd:
    auVar33 = auVar33 >> 0x68;
    break;
  case 0xe:
    auVar33 = auVar33 >> 0x70;
    break;
  case 0xf:
    auVar33 = auVar33 >> 0x78;
  }
  auVar22[0] = -(auVar33[0] == '\0');
  auVar22[1] = -(auVar33[1] == '\0');
  auVar22[2] = -(auVar33[2] == '\0');
  auVar22[3] = -(auVar33[3] == '\0');
  auVar22[4] = -(auVar33[4] == '\0');
  auVar22[5] = -(auVar33[5] == '\0');
  auVar22[6] = -(auVar33[6] == '\0');
  auVar22[7] = -(auVar33[7] == '\0');
  auVar22[8] = -(auVar33[8] == '\0');
  auVar22[9] = -(auVar33[9] == '\0');
  auVar22[10] = -(auVar33[10] == '\0');
  auVar22[0xb] = -(auVar33[0xb] == '\0');
  auVar22[0xc] = -(auVar33[0xc] == '\0');
  auVar22[0xd] = -(auVar33[0xd] == '\0');
  auVar22[0xe] = -(auVar33[0xe] == '\0');
  auVar22[0xf] = -(auVar33[0xf] == '\0');
  uVar4 = (ushort)(SUB161(auVar22 >> 7,0) & 1) | (ushort)(SUB161(auVar22 >> 0xf,0) & 1) << 1 |
          (ushort)(SUB161(auVar22 >> 0x17,0) & 1) << 2 |
          (ushort)(SUB161(auVar22 >> 0x1f,0) & 1) << 3 |
          (ushort)(SUB161(auVar22 >> 0x27,0) & 1) << 4 |
          (ushort)(SUB161(auVar22 >> 0x2f,0) & 1) << 5 |
          (ushort)(SUB161(auVar22 >> 0x37,0) & 1) << 6 |
          (ushort)(SUB161(auVar22 >> 0x3f,0) & 1) << 7 |
          (ushort)(SUB161(auVar22 >> 0x47,0) & 1) << 8 |
          (ushort)(SUB161(auVar22 >> 0x4f,0) & 1) << 9 |
          (ushort)(SUB161(auVar22 >> 0x57,0) & 1) << 10 |
          (ushort)(SUB161(auVar22 >> 0x5f,0) & 1) << 0xb |
          (ushort)(SUB161(auVar22 >> 0x67,0) & 1) << 0xc |
          (ushort)(SUB161(auVar22 >> 0x6f,0) & 1) << 0xd |
          (ushort)(SUB161(auVar22 >> 0x77,0) & 1) << 0xe | (ushort)(auVar22[0xf] >> 7) << 0xf;
  if (uVar4 == 0) {
    if (uVar21 == 0) {
      if ((*pauVar20)[1] == '\0') goto LAB_14000b5e9;
      goto FUN_14000b2a0;
    }
  }
  else {
    uVar3 = 0;
    if (uVar4 != 0) {
      for (; (uVar4 >> uVar3 & 1) == 0; uVar3 = uVar3 + 1) {
      }
    }
    lVar25 = auVar33._8_8_;
    switch(-uVar3) {
    case 0:
      auVar33 = ZEXT816(0);
      break;
    case 0xfffffff1:
      auVar26._0_8_ = auVar33._0_8_ << 8;
      auVar26._8_8_ = lVar25 << 8 | auVar33._0_8_ >> 0x38;
      auVar33 = auVar26 >> 8;
      break;
    case 0xfffffff2:
      auVar27._0_8_ = auVar33._0_8_ << 0x10;
      auVar27._8_8_ = lVar25 << 0x10 | auVar33._0_8_ >> 0x30;
      auVar33 = auVar27 >> 0x10;
      break;
    case 0xfffffff3:
      auVar28._0_8_ = auVar33._0_8_ << 0x18;
      auVar28._8_8_ = lVar25 << 0x18 | auVar33._0_8_ >> 0x28;
      auVar33 = auVar28 >> 0x18;
      break;
    case 0xfffffff4:
      auVar29._0_8_ = auVar33._0_8_ << 0x20;
      auVar29._8_8_ = lVar25 << 0x20 | auVar33._0_8_ >> 0x20;
      auVar33 = auVar29 >> 0x20;
      break;
    case 0xfffffff5:
      auVar30._0_8_ = auVar33._0_8_ << 0x28;
      auVar30._8_8_ = lVar25 << 0x28 | auVar33._0_8_ >> 0x18;
      auVar33 = auVar30 >> 0x28;
      break;
    case 0xfffffff6:
      auVar31._0_8_ = auVar33._0_8_ << 0x30;
      auVar31._8_8_ = lVar25 << 0x30 | auVar33._0_8_ >> 0x10;
      auVar33 = auVar31 >> 0x30;
      break;
    case 0xfffffff7:
      auVar32._0_8_ = auVar33._0_8_ << 0x38;
      auVar32._8_8_ = lVar25 << 0x38 | auVar33._0_8_ >> 8;
      auVar33 = auVar32 >> 0x38;
      break;
    case 0xfffffff8:
      auVar33._8_8_ = 0;
      break;
    case 0xfffffff9:
      auVar5._8_8_ = 0;
      auVar5._0_8_ = auVar33._0_8_ << 8;
      auVar33 = (auVar5 << 0x40) >> 0x48;
      break;
    case 0xfffffffa:
      auVar6._8_8_ = 0;
      auVar6._0_8_ = auVar33._0_8_ << 0x10;
      auVar33 = (auVar6 << 0x40) >> 0x50;
      break;
    case 0xfffffffb:
      auVar7._8_8_ = 0;
      auVar7._0_8_ = auVar33._0_8_ << 0x18;
      auVar33 = (auVar7 << 0x40) >> 0x58;
      break;
    case 0xfffffffc:
      auVar8._8_8_ = 0;
      auVar8._0_8_ = auVar33._0_8_ << 0x20;
      auVar33 = (auVar8 << 0x40) >> 0x60;
      break;
    case 0xfffffffd:
      auVar9._8_8_ = 0;
      auVar9._0_8_ = auVar33._0_8_ << 0x28;
      auVar33 = (auVar9 << 0x40) >> 0x68;
      break;
    case 0xfffffffe:
      auVar10._8_8_ = 0;
      auVar10._0_8_ = auVar33._0_8_ << 0x30;
      auVar33 = (auVar10 << 0x40) >> 0x70;
      break;
    case 0xffffffff:
      auVar11._8_8_ = 0;
      auVar11._0_8_ = auVar33._0_8_ << 0x38;
      auVar33 = (auVar11 << 0x40) >> 0x78;
    }
    if (uVar21 == 0 || (ulonglong)uVar3 < 0x10 - uVar21) goto LAB_14000b5e9;
  }
  auVar34 = pauVar20[1];
  auVar23[0] = -(auVar34[0] == '\0');
  auVar23[1] = -(auVar34[1] == '\0');
  auVar23[2] = -(auVar34[2] == '\0');
  auVar23[3] = -(auVar34[3] == '\0');
  auVar23[4] = -(auVar34[4] == '\0');
  auVar23[5] = -(auVar34[5] == '\0');
  auVar23[6] = -(auVar34[6] == '\0');
  lVar25 = auVar34._8_8_;
  auVar23[7] = -(auVar34[7] == '\0');
  auVar23[8] = -(auVar34[8] == '\0');
  auVar23[9] = -(auVar34[9] == '\0');
  auVar23[10] = -(auVar34[10] == '\0');
  auVar23[0xb] = -(auVar34[0xb] == '\0');
  auVar23[0xc] = -(auVar34[0xc] == '\0');
  auVar23[0xd] = -(auVar34[0xd] == '\0');
  auVar23[0xe] = -(auVar34[0xe] == '\0');
  auVar23[0xf] = -(auVar34[0xf] == '\0');
  uVar4 = (ushort)(SUB161(auVar23 >> 7,0) & 1) | (ushort)(SUB161(auVar23 >> 0xf,0) & 1) << 1 |
          (ushort)(SUB161(auVar23 >> 0x17,0) & 1) << 2 |
          (ushort)(SUB161(auVar23 >> 0x1f,0) & 1) << 3 |
          (ushort)(SUB161(auVar23 >> 0x27,0) & 1) << 4 |
          (ushort)(SUB161(auVar23 >> 0x2f,0) & 1) << 5 |
          (ushort)(SUB161(auVar23 >> 0x37,0) & 1) << 6 |
          (ushort)(SUB161(auVar23 >> 0x3f,0) & 1) << 7 |
          (ushort)(SUB161(auVar23 >> 0x47,0) & 1) << 8 |
          (ushort)(SUB161(auVar23 >> 0x4f,0) & 1) << 9 |
          (ushort)(SUB161(auVar23 >> 0x57,0) & 1) << 10 |
          (ushort)(SUB161(auVar23 >> 0x5f,0) & 1) << 0xb |
          (ushort)(SUB161(auVar23 >> 0x67,0) & 1) << 0xc |
          (ushort)(SUB161(auVar23 >> 0x6f,0) & 1) << 0xd |
          (ushort)(SUB161(auVar23 >> 0x77,0) & 1) << 0xe | (ushort)(auVar23[0xf] >> 7) << 0xf;
  if (uVar4 != 0) {
    uVar3 = 0;
    if (uVar4 != 0) {
      for (; (uVar4 >> uVar3 & 1) == 0; uVar3 = uVar3 + 1) {
      }
    }
    if ((uVar3 - uVar21) + 0x10 < 0x11) {
      uVar21 = auVar34._0_8_;
      switch(-uVar3) {
      case 0:
        auVar34 = ZEXT816(0);
        break;
      case 0xfffffff1:
        auVar34._0_8_ = uVar21 << 8;
        auVar34._8_8_ = lVar25 << 8 | uVar21 >> 0x38;
        break;
      case 0xfffffff2:
        auVar34._0_8_ = uVar21 << 0x10;
        auVar34._8_8_ = lVar25 << 0x10 | uVar21 >> 0x30;
        break;
      case 0xfffffff3:
        auVar34._0_8_ = uVar21 << 0x18;
        auVar34._8_8_ = lVar25 << 0x18 | uVar21 >> 0x28;
        break;
      case 0xfffffff4:
        auVar34._0_8_ = uVar21 << 0x20;
        auVar34._8_8_ = lVar25 << 0x20 | uVar21 >> 0x20;
        break;
      case 0xfffffff5:
        auVar34._0_8_ = uVar21 << 0x28;
        auVar34._8_8_ = lVar25 << 0x28 | uVar21 >> 0x18;
        break;
      case 0xfffffff6:
        auVar34._0_8_ = uVar21 << 0x30;
        auVar34._8_8_ = lVar25 << 0x30 | uVar21 >> 0x10;
        break;
      case 0xfffffff7:
        auVar34._0_8_ = uVar21 << 0x38;
        auVar34._8_8_ = lVar25 << 0x38 | uVar21 >> 8;
        break;
      case 0xfffffff8:
        auVar12._8_8_ = 0;
        auVar12._0_8_ = uVar21;
        auVar34 = auVar12 << 0x40;
        break;
      case 0xfffffff9:
        auVar13._8_8_ = 0;
        auVar13._0_8_ = uVar21 << 8;
        auVar34 = auVar13 << 0x40;
        break;
      case 0xfffffffa:
        auVar14._8_8_ = 0;
        auVar14._0_8_ = uVar21 << 0x10;
        auVar34 = auVar14 << 0x40;
        break;
      case 0xfffffffb:
        auVar15._8_8_ = 0;
        auVar15._0_8_ = uVar21 << 0x18;
        auVar34 = auVar15 << 0x40;
        break;
      case 0xfffffffc:
        auVar16._8_8_ = 0;
        auVar16._0_8_ = uVar21 << 0x20;
        auVar34 = auVar16 << 0x40;
        break;
      case 0xfffffffd:
        auVar17._8_8_ = 0;
        auVar17._0_8_ = uVar21 << 0x28;
        auVar34 = auVar17 << 0x40;
        break;
      case 0xfffffffe:
        auVar18._8_8_ = 0;
        auVar18._0_8_ = uVar21 << 0x30;
        auVar34 = auVar18 << 0x40;
        break;
      case 0xffffffff:
        auVar19._8_8_ = 0;
        auVar19._0_8_ = uVar21 << 0x38;
        auVar34 = auVar19 << 0x40;
      }
      auVar33 = auVar33 | auVar34;
LAB_14000b5e9:
      bVar2 = *param_1;
      while( true ) {
        if (bVar2 == 0) {
          return (byte *)0x0;
        }
        auVar24[0] = -(bVar2 == auVar33[0]);
        auVar24[1] = -(bVar2 == auVar33[1]);
        auVar24[2] = -(bVar2 == auVar33[2]);
        auVar24[3] = -(bVar2 == auVar33[3]);
        auVar24[4] = -(bVar2 == auVar33[4]);
        auVar24[5] = -(bVar2 == auVar33[5]);
        auVar24[6] = -(bVar2 == auVar33[6]);
        auVar24[7] = -(bVar2 == auVar33[7]);
        auVar24[8] = -(bVar2 == auVar33[8]);
        auVar24[9] = -(bVar2 == auVar33[9]);
        auVar24[10] = -(bVar2 == auVar33[10]);
        auVar24[0xb] = -(bVar2 == auVar33[0xb]);
        auVar24[0xc] = -(bVar2 == auVar33[0xc]);
        auVar24[0xd] = -(bVar2 == auVar33[0xd]);
        auVar24[0xe] = -(bVar2 == auVar33[0xe]);
        auVar24[0xf] = -(bVar2 == auVar33[0xf]);
        if ((((((((((((((((SUB161(auVar24 >> 7,0) & 1) != 0 || (SUB161(auVar24 >> 0xf,0) & 1) != 0)
                        || (SUB161(auVar24 >> 0x17,0) & 1) != 0) ||
                       (SUB161(auVar24 >> 0x1f,0) & 1) != 0) || (SUB161(auVar24 >> 0x27,0) & 1) != 0
                      ) || (SUB161(auVar24 >> 0x2f,0) & 1) != 0) ||
                    (SUB161(auVar24 >> 0x37,0) & 1) != 0) || (SUB161(auVar24 >> 0x3f,0) & 1) != 0)
                  || (SUB161(auVar24 >> 0x47,0) & 1) != 0) || (SUB161(auVar24 >> 0x4f,0) & 1) != 0)
                || (SUB161(auVar24 >> 0x57,0) & 1) != 0) || (SUB161(auVar24 >> 0x5f,0) & 1) != 0) ||
              (SUB161(auVar24 >> 0x67,0) & 1) != 0) || (SUB161(auVar24 >> 0x6f,0) & 1) != 0) ||
            (SUB161(auVar24 >> 0x77,0) & 1) != 0) || auVar24[0xf] < '\0') break;
        bVar2 = param_1[1];
        param_1 = param_1 + 1;
      }
      return param_1;
    }
  }
FUN_14000b2a0:
  bVar2 = *param_2;
  abStack_38[0] = 0;
  abStack_38[1] = 0;
  abStack_38[2] = 0;
  abStack_38[3] = 0;
  abStack_38[4] = 0;
  abStack_38[5] = 0;
  abStack_38[6] = 0;
  abStack_38[7] = 0;
  abStack_38[8] = 0;
  abStack_38[9] = 0;
  abStack_38[10] = 0;
  abStack_38[0xb] = 0;
  abStack_38[0xc] = 0;
  abStack_38[0xd] = 0;
  abStack_38[0xe] = 0;
  abStack_38[0xf] = 0;
  abStack_38[0x10] = 0;
  abStack_38[0x11] = 0;
  abStack_38[0x12] = 0;
  abStack_38[0x13] = 0;
  abStack_38[0x14] = 0;
  abStack_38[0x15] = 0;
  abStack_38[0x16] = 0;
  abStack_38[0x17] = 0;
  abStack_38[0x18] = 0;
  abStack_38[0x19] = 0;
  abStack_38[0x1a] = 0;
  abStack_38[0x1b] = 0;
  abStack_38[0x1c] = 0;
  abStack_38[0x1d] = 0;
  abStack_38[0x1e] = 0;
  abStack_38[0x1f] = 0;
  while (bVar2 != 0) {
    abStack_38[(longlong)(int)(uint)bVar2 >> 3] =
         abStack_38[(longlong)(int)(uint)bVar2 >> 3] | '\x01' << (bVar2 & 7);
    pbVar1 = param_2 + 1;
    param_2 = param_2 + 1;
    bVar2 = *pbVar1;
  }
  bVar2 = *param_1;
  while( true ) {
    if (bVar2 == 0) {
      return (byte *)0x0;
    }
    if ((abStack_38[bVar2 >> 3] >> (bVar2 & 7) & 1) != 0) break;
    bVar2 = param_1[1];
    param_1 = param_1 + 1;
  }
  return param_1;
}

