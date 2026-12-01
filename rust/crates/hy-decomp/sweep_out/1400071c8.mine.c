
/* Library Function - Single Match
    public: __cdecl _LocaleUpdate::_LocaleUpdate(struct __crt_locale_pointers * __ptr64 const)
   __ptr64
   
   Libraries: Visual Studio 2017 Debug, Visual Studio 2017 Release, Visual Studio 2019 Debug, Visual
   Studio 2019 Release */

__crt_locale_pointers * __thiscall _LocaleUpdate::_LocaleUpdate(__crt_locale_pointers *param_1)

{
  __crt_locale_pointers *p_Var1;
  uint uVar2;
  longlong lVar3;
  undefined4 *in_RDX;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  
  param_1[0x18] = (__crt_locale_pointers)0x0;
  p_Var1 = param_1 + 8;
  if (in_RDX == (undefined4 *)0x0) {
    if (DAT_14001ad90 != 0) {
      lVar3 = FUN_140005f60();
      *(longlong *)param_1 = lVar3;
      *(longlong *)p_Var1 = *(longlong *)(lVar3 + 0x90);
      *(undefined8 *)(param_1 + 0x10) = *(undefined8 *)(lVar3 + 0x88);
      __acrt_update_locale_info(lVar3,(longlong *)p_Var1);
      FUN_14000a7c8(*(longlong *)param_1,(longlong *)(param_1 + 0x10));
      uVar2 = *(uint *)(*(longlong *)param_1 + 0x3a8);
      if ((uVar2 & 2) == 0) {
        *(uint *)(*(longlong *)param_1 + 0x3a8) = uVar2 | 2;
        param_1[0x18] = (__crt_locale_pointers)0x1;
        return param_1;
      }
      return param_1;
    }
    uVar4 = PTR_PTR_14001a768._0_4_;
    uVar5 = PTR_PTR_14001a768._4_4_;
    uVar6 = PTR_DAT_14001a770._0_4_;
    uVar7 = PTR_DAT_14001a770._4_4_;
  }
  else {
    uVar4 = *in_RDX;
    uVar5 = in_RDX[1];
    uVar6 = in_RDX[2];
    uVar7 = in_RDX[3];
  }
  *(undefined4 *)p_Var1 = uVar4;
  *(undefined4 *)(param_1 + 0xc) = uVar5;
  *(undefined4 *)(param_1 + 0x10) = uVar6;
  *(undefined4 *)(param_1 + 0x14) = uVar7;
  return param_1;
}

