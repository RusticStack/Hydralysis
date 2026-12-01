
/* Library Function - Single Match
    public: __cdecl std::exception::exception(class std::exception const & __ptr64) __ptr64
   
   Library: Visual Studio 2019 Release */

exception * __thiscall std::exception::exception(exception *param_1)

{
  longlong in_RDX;
  
  *(undefined ***)param_1 = vftable;
  *(longlong *)(param_1 + 8) = 0;
  *(undefined8 *)(param_1 + 0x10) = 0;
  FUN_1400043c0((longlong *)(in_RDX + 8),(longlong *)(param_1 + 8));
  return param_1;
}

