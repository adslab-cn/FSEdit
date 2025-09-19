package basic.FAME;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;

@Getter
@AllArgsConstructor
public class FAMEMasterKey {
    Element g;
    Element h;
    Element[] a;
    Element[] b;
    Element[] g_d;
}
