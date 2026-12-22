package FakeTime;
BEGIN { *CORE::GLOBAL::time = sub () { $ENV{FAKE_NOW} || CORE::time() }; }
1;
