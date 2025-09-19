package basic.EQS;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class EQSPublicParam {
    private EQSSecretKey eqsSecretKey;//公钥
    private EQSPublicKey eqsPubKey;//私钥
    transient private Element P1;//P'
    transient private Element P;//P
    private Integer L;
    public int getLen(){
        int len = eqsSecretKey.getLen();
        return len;
    }
    public int getLen1(){
        int len = eqsPubKey.getLen();
        return len;
    }
}
