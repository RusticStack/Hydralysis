
longlong _updatetlocinfoEx_nolock(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  
  if ((param_2 == 0) || (param_1 == (longlong *)0x0)) {
    param_2 = 0;
  }
  else {
    lVar1 = *param_1;
    if (lVar1 != param_2) {
      *param_1 = param_2;
      __acrt_add_locale_ref(param_2);
      if (((lVar1 != 0) && (__acrt_release_locale_ref(lVar1), *(int *)(lVar1 + 0x10) == 0)) &&
         (lVar1 != 0x14001a610)) {
        __acrt_free_locale(lVar1);
      }
    }
  }
  return param_2;
}

