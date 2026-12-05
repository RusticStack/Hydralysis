
/* Library Function - Single Match
    __acrt_locale_free_numeric
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_locale_free_numeric(longlong *param_1)

{
  if (param_1 != (longlong *)0x0) {
    if ((undefined *)*param_1 != PTR_DAT_14001a780) {
      FUN_1400066f0((undefined *)*param_1);
    }
    if ((undefined *)param_1[1] != PTR_DAT_14001a788) {
      FUN_1400066f0((undefined *)param_1[1]);
    }
    if ((undefined *)param_1[2] != PTR_DAT_14001a790) {
      FUN_1400066f0((undefined *)param_1[2]);
    }
    if ((undefined *)param_1[0xb] != PTR_DAT_14001a7d8) {
      FUN_1400066f0((undefined *)param_1[0xb]);
    }
    if ((undefined *)param_1[0xc] != PTR_DAT_14001a7e0) {
      FUN_1400066f0((undefined *)param_1[0xc]);
    }
  }
  return;
}

