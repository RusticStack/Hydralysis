
void FUN_140001780(void)

{
  dword dVar1;
  qword qStackX_8;
  qword aqStackX_10 [3];
  qword aqStack_18 [2];
  
  if (qRam000000014001a040 != 0x2b992ddfa232) {
    qRam000000014001a080 = ~qRam000000014001a040;
    return;
  }
  qStackX_8 = 0;
  (*pcRam0000000140010040)(&qStackX_8);
  aqStack_18[0] = qStackX_8;
  dVar1 = (*pcRam0000000140010038)();
  aqStack_18[0] = aqStack_18[0] ^ dVar1;
  dVar1 = (*pcRam0000000140010030)();
  aqStack_18[0] = aqStack_18[0] ^ dVar1;
  (*pcRam0000000140010028)(aqStackX_10);
  qRam000000014001a040 =
       (aqStackX_10[0] << 0x20 ^ aqStackX_10[0] ^ aqStack_18[0] ^ (qword)aqStack_18) &
       0xffffffffffff;
  if (qRam000000014001a040 == 0x2b992ddfa232) {
    qRam000000014001a040 = 0x2b992ddfa233;
  }
  qRam000000014001a080 = ~qRam000000014001a040;
  return;
}

