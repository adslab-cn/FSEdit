package mytest.sp_absc;

import basic.EQS.EQSPublicKey;
import basic.EQS.EQSSecretKey;
import lombok.AllArgsConstructor;
import lombok.Getter;
import mytest.sp_absc.PABS.PABSAtrrKey;

import java.io.Serializable;

@Getter
@AllArgsConstructor
public class SPABSCEncryptionKey implements Serializable {
    private transient  EQSPublicKey eqsPublicKey;
    private EQSSecretKey eqsSecretKey;
    private PABSAtrrKey attrKey;
}
