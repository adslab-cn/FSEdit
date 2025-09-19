package test.finalTest;

import junit.framework.TestCase;
import test.finalTest.ABE.CESTest;
import test.finalTest.ABE.PESTest;
import test.finalTest.ABE.Water_CPABETest;
import test.finalTest.EQS.AAEQTest;
import test.finalTest.EQS.ABEQSTest;
import test.finalTest.EQS.EQSTest;

public class TestAll extends TestCase {

    public void testEQS(){
        AAEQTest aaeqTest = new AAEQTest();
        aaeqTest.testMsgChange();
        aaeqTest.testAttrChange();

        ABEQSTest abeqsTest = new ABEQSTest();
        abeqsTest.testMsgChange();
        abeqsTest.testAttrChange();
        abeqsTest.testAttrChange_G1();
        abeqsTest.testMsgChange_G1();

//        EQSTest eqsTest = new EQSTest();
//        eqsTest.testMsgChange();

        //        PSSTest pssTest = new PSSTest();
//        pssTest.testAttrChange();
//        pssTest.testMsgNumChange();
//        pssTest.testPuncSanChange();
//        pssTest.testPuncTime();
//        pssTest.testPuncSecretKeySize();
//        pssTest.testSanitizeBlockChange();
    }

    public void testSS(){

        FSEditTest_G1 fsEditTest_g1 = new FSEditTest_G1();
        fsEditTest_g1.testAttrChange();
        fsEditTest_g1.testMsgNumChange();
//        fsEditTest_g1.testPuncSanChange();
//        fsEditTest_g1.testPuncTime();
        fsEditTest_g1.testPuncSecretKeySize();
//        fsEditTest_g1.testSanitizeBlockChange();
//
//        TDSC_MSPTest tdsc_mspTest = new TDSC_MSPTest();
//        tdsc_mspTest.testAttrChange();
//        tdsc_mspTest.testMsgNumChange();
//        tdsc_mspTest.testSanitizeBlockChange();
//
//        P3STest p3STest =new P3STest();
//        p3STest.testAttrChange();
//        p3STest.testMsgNumChange();
//        p3STest.testSanitizeBlockChange();

//        EIUSSTest eiussTest = new EIUSSTest();
//        eiussTest.testMsgChange();
//
//        AAEQTest aaeqTest = new AAEQTest();
//        aaeqTest.testMsgChange();
//
//        ABEQSTest abeqsTest = new ABEQSTest();
//        abeqsTest.testMsgChange();
//
//        EQSTest eqsTest = new EQSTest();
//        eqsTest.testMsgChange();
    }

    public void testABE(){
        Water_CPABETest water_cpabeTest = new Water_CPABETest();
        water_cpabeTest.testAttrChange();
        CESTest cesTest = new CESTest();
        cesTest.testAttrChange();
        PESTest pesTest =new PESTest();
        pesTest.testAttrChange();
    }

}
