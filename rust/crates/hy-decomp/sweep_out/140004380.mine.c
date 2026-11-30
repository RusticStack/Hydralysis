
void _CallSettingFrame(undefined8 param_1,undefined8 *param_2)

{
  code *pcVar1;
  undefined8 uVar2;
  
  pcVar1 = (code *)FUN_1400021f0(param_1,*param_2);
  (*pcVar1)();
  uVar2 = FUN_140002220();
  FUN_1400021f0(uVar2,*param_2,2);
  return;
}

