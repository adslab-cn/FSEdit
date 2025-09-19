package mytest.sp_absc.PABS;

import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class PABSPublicParam {
    int n;
    Element g;
    Element h;
    Element A;
    Element V0;
    Element[] V;
    Element mu;
    PABSPublicParam(int n, Element g, Element h, Element A,Element V0, Element[] V,Element mu){
        this.n = n;
        this.g = g;
        this.h = h;
        this.A = A;
        this.V0 = V0;
        this.V = V;
        this.mu = mu;
    }

}
