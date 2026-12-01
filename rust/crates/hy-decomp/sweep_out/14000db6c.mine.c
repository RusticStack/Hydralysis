
undefined8 FUN_14000db6c(uint param_1,longlong param_2)

{
  BOOL BVar1;
  DWORD DVar2;
  longlong lVar3;
  longlong lVar4;
  HANDLE hObject;
  undefined8 uVar5;
  
  lVar3 = FUN_140008b10(param_1);
  if (lVar3 != -1) {
    if (((param_1 == 1) && ((*(byte *)(DAT_14001b060 + 200) & 1) != 0)) ||
       ((param_1 == 2 && ((*(byte *)(DAT_14001b060 + 0x80) & 1) != 0)))) {
      lVar3 = FUN_140008b10(2);
      lVar4 = FUN_140008b10(1);
      if (lVar4 == lVar3) goto LAB_14000db8e;
    }
    hObject = (HANDLE)FUN_140008b10(param_1);
    BVar1 = CloseHandle(hObject);
    if (BVar1 == 0) {
      DVar2 = GetLastError();
      goto LAB_14000dbec;
    }
  }
LAB_14000db8e:
  DVar2 = 0;
LAB_14000dbec:
  FUN_140008a54(param_1);
  *(undefined1 *)
   ((&DAT_14001b060)[(longlong)(int)param_1 >> 6] + 0x38 + (ulonglong)(param_1 & 0x3f) * 0x48) = 0;
  if (DVar2 == 0) {
    uVar5 = 0;
  }
  else {
    FUN_140006604(DVar2,param_2);
    uVar5 = 0xffffffff;
  }
  return uVar5;
}

