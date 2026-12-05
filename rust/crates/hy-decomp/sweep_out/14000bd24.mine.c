
LPCWSTR FUN_14000bd24(char *param_1,char *param_2)

{
  uint uVar1;
  uint uVar2;
  INT_PTR IVar3;
  LPCWSTR pWVar4;
  LPCWSTR pWVar5;
  undefined1 local_res18 [8];
  longlong local_98;
  longlong local_90;
  char local_80;
  undefined8 local_78;
  undefined8 local_70;
  LPCWSTR local_68;
  undefined8 local_60;
  undefined8 local_58;
  char local_50;
  undefined8 local_48;
  undefined8 local_40;
  LPCWSTR local_38;
  undefined8 local_30;
  undefined8 local_28;
  char local_20;
  
  local_48 = 0;
  local_40 = 0;
  local_38 = (LPCWSTR)0x0;
  local_30 = 0;
  local_28 = 0;
  local_20 = '\0';
  local_78 = 0;
  local_70 = 0;
  local_68 = (LPCWSTR)0x0;
  local_60 = 0;
  local_58 = 0;
  local_50 = '\0';
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_98,(__crt_locale_pointers *)0x0);
  uVar2 = 0xfde9;
  if (*(int *)(local_90 + 0xc) == 0xfde9) {
    if (local_80 != '\0') {
      *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
    }
    uVar1 = 0xfde9;
  }
  else {
    IVar3 = FUN_140009958();
    if ((int)IVar3 == 0) {
      if (local_80 != '\0') {
        *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
      }
      uVar1 = 1;
    }
    else {
      if (local_80 != '\0') {
        *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
      }
      uVar1 = 0;
    }
  }
  uVar1 = FUN_14000675c(param_1,(longlong)&local_48,local_res18,uVar1);
  pWVar5 = (LPCWSTR)0x0;
  if (uVar1 == 0) {
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_98,(__crt_locale_pointers *)0x0);
    if (*(int *)(local_90 + 0xc) == 0xfde9) {
      if (local_80 != '\0') {
        *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
      }
    }
    else {
      IVar3 = FUN_140009958();
      if ((int)IVar3 == 0) {
        if (local_80 != '\0') {
          *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
        }
        uVar2 = 1;
      }
      else {
        if (local_80 != '\0') {
          *(uint *)(local_98 + 0x3a8) = *(uint *)(local_98 + 0x3a8) & 0xfffffffd;
        }
        uVar2 = 0;
      }
    }
    uVar2 = FUN_14000675c(param_2,(longlong)&local_78,local_res18,uVar2);
    pWVar5 = local_68;
    if (uVar2 == 0) {
      uVar2 = SetEnvironmentVariableW(local_38,local_68);
      pWVar4 = (LPCWSTR)(ulonglong)uVar2;
      goto LAB_14000be87;
    }
  }
  pWVar4 = (LPCWSTR)0x0;
LAB_14000be87:
  if (local_50 != '\0') {
    FUN_1400066f0(pWVar5);
  }
  if (local_20 != '\0') {
    FUN_1400066f0(local_38);
  }
  return pWVar4;
}

